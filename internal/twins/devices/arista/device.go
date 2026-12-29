package arista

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

// Twin simulates Arista Networks EOS switches (DCS-7050X3, DCS-7280R3, DCS-7060X,
// CCS-720XP, vEOS-lab, and cEOSLab) across SSH CLI or Bash shell, HTTPS eAPI
// JSON-RPC, and SNMPv1/v2c.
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

// New creates an Arista EOS device twin backed by the shared SQLite store.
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
func (t *Twin) Vendor() string      { return "arista" }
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
			cert, err := generateAristaCert(st, t.ip)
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

func generateAristaCert(st DeviceState, ip netip.Addr) (*tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate arista key: %w", err)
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
			Organization:       []string{"Arista Networks, Inc."},
			OrganizationalUnit: []string{"EOS"},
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
		return nil, fmt.Errorf("create arista cert: %w", err)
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
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.HardwareRev == "" {
		st.HardwareRev = p.HardwareRev
	}
	if st.Version == "" {
		st.Version = p.DefaultVersion
	}
	if st.InternalBuild == "" {
		st.InternalBuild = p.InternalBuild
	}
	if st.Architecture == "" {
		st.Architecture = p.Architecture
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.SerialPrefix)
	}
	if st.SystemMAC == "" {
		st.SystemMAC = deterministicMAC(t.id, 0)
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

	prof := InferProfile(seed.Profile, seed.Model)
	st := t.baselineStateForProfile(prof)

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
	if seed.ShellMode != "" {
		st.SSH.ShellMode = seed.ShellMode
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
			if iface.Speed == "" {
				iface.Speed = "10Gbps"
			}
			ifaces[i] = iface
		}
		st.Interfaces = ifaces
	}
	if len(seed.StaticRoutes) > 0 {
		st.StaticRoutes = append([]StaticRoute(nil), seed.StaticRoutes...)
	}
	if seed.SSH != nil {
		if seed.SSH.ServerVersion != "" {
			st.SSH.ServerVersion = seed.SSH.ServerVersion
		}
		if seed.SSH.ShellMode != "" {
			st.SSH.ShellMode = seed.SSH.ShellMode
		}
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
// HTTPS eAPI JSON-RPC + Command Explorer
// -----------------------------------------------------------------------------

func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/", "/explorer.html":
		t.handleExplorer(w, r)
	case "/command-api":
		t.handleEAPI(w, r)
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

func (t *Twin) handleExplorer(w http.ResponseWriter, r *http.Request) {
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
<title>Arista EOS Command API - %s</title>
</head>
<body>
  <h1>Arista Command API (%s)</h1>
  <p>Hostname: %s | Model: %s</p>
  <p>JSON-RPC endpoint: <code>/command-api</code></p>
</body>
</html>`, st.Hostname, st.Model, st.Hostname, st.Model)
}

func (t *Twin) handleEAPI(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	u, p, ok := r.BasicAuth()
	if !ok || u != st.Username || p != st.Password {
		w.Header().Set("WWW-Authenticate", `Basic realm="Arista eAPI"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":401,"message":"Unauthorized"},"id":null}`))
		return
	}

	var rpcReq struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  struct {
			Version int      `json:"version"`
			Cmds    []string `json:"cmds"`
			Format  string   `json:"format"`
		} `json:"params"`
		ID any `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&rpcReq); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","error":{"code":-32700,"message":"Parse error"},"id":null}`))
		return
	}

	sess := &eosCLISession{twin: t, user: u, host: st.Hostname, enabled: true}
	results := make([]map[string]any, 0, len(rpcReq.Params.Cmds))
	for _, cmd := range rpcReq.Params.Cmds {
		out, _ := sess.Exec(r.Context(), cmd)
		results = append(results, map[string]any{"output": out})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      rpcReq.ID,
		"result":  results,
	})
}

func (t *Twin) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":         t.id,
		"vendor":     "arista",
		"profile":    st.Profile,
		"model":      st.Model,
		"version":    st.effectiveVersion(),
		"hostname":   st.Hostname,
		"serial":     st.Serial,
		"shell_mode": st.effectiveShellMode(),
	})
}

// -----------------------------------------------------------------------------
// SNMPv1/v2c (MIB-II + ENTITY-MIB + ARISTA-PRODUCTS-MIB)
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
		"1.3.6.1.2.1.47.1.1.1.1.13.1": {Type: gosnmp.OctetString, Value: st.Model},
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
// SSH CLI (Arista EOS CLI & EOS Bash Shell)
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
		if st.effectiveShellMode() == ShellModeBash {
			return &eosBashSession{
				twin: t,
				user: user,
				host: st.Hostname,
				env: map[string]string{
					"PATH":     "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
					"SHELL":    "/bin/bash",
					"HOME":     "/home/" + user,
					"USER":     user,
					"LOGNAME":  user,
					"HOSTNAME": st.Hostname,
				},
			}
		}
		return &eosCLISession{
			twin:    t,
			user:    user,
			host:    st.Hostname,
			enabled: true,
		}
	})
}

type eosCLISession struct {
	twin       *Twin
	user       string
	host       string
	enabled    bool
	configMode bool
	ifaceName  string
}

func (s *eosCLISession) Banner() string { return "" }

func (s *eosCLISession) Prompt() string {
	if s.ifaceName != "" {
		return fmt.Sprintf("%s(config-if-%s)#", s.host, s.ifaceName)
	}
	if s.configMode {
		return fmt.Sprintf("%s(config)#", s.host)
	}
	if s.enabled {
		return fmt.Sprintf("%s#", s.host)
	}
	return fmt.Sprintf("%s>", s.host)
}

func (s *eosCLISession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	// Support EOS `| include <pat>`, `| grep <pat>`, `| no-more`
	base, filter := splitEOSPipe(trimmed)
	out, exit := s.execCore(ctx, strings.TrimSpace(base))
	if filter != "" && out != "" {
		var kept []string
		for _, ln := range strings.Split(out, "\n") {
			if strings.Contains(ln, filter) {
				kept = append(kept, ln)
			}
		}
		out = strings.Join(kept, "\n")
	}
	return out, exit
}

func splitEOSPipe(line string) (string, string) {
	idx := strings.Index(line, "|")
	if idx < 0 {
		return line, ""
	}
	base := strings.TrimSpace(line[:idx])
	right := strings.TrimSpace(line[idx+1:])
	low := strings.ToLower(right)
	switch {
	case strings.HasPrefix(low, "include "):
		return base, strings.TrimSpace(right[8:])
	case strings.HasPrefix(low, "grep "):
		return base, strings.TrimSpace(right[5:])
	default:
		return base, ""
	}
}

func (s *eosCLISession) execCore(ctx context.Context, cmd string) (string, bool) {
	low := strings.ToLower(cmd)
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return "", false
	}

	if s.configMode {
		switch {
		case low == "end":
			s.configMode = false
			s.ifaceName = ""
			return "", false
		case low == "exit":
			if s.ifaceName != "" {
				s.ifaceName = ""
				return "", false
			}
			s.configMode = false
			return "", false
		case strings.HasPrefix(low, "hostname ") && len(fields) >= 2:
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			st.Hostname = fields[1]
			s.host = fields[1]
			_ = s.twin.repo.Put(ctx, "state", "current", st)
			s.twin.mu.Unlock()
			return "", false
		case strings.HasPrefix(low, "interface ") && len(fields) >= 2:
			s.ifaceName = fields[1]
			return "", false
		case strings.HasPrefix(low, "description ") && s.ifaceName != "":
			desc := strings.TrimSpace(cmd[len("description "):])
			s.twin.mu.Lock()
			st := s.twin.loadStateLocked(ctx)
			for i := range st.Interfaces {
				if strings.EqualFold(st.Interfaces[i].Name, s.ifaceName) {
					st.Interfaces[i].Description = desc
					_ = s.twin.repo.Put(ctx, "state", "current", st)
					break
				}
			}
			s.twin.mu.Unlock()
			return "", false
		case low == "shutdown" && s.ifaceName != "":
			s.setInterfaceAdmin(ctx, s.ifaceName, false)
			return "", false
		case low == "no shutdown" && s.ifaceName != "":
			s.setInterfaceAdmin(ctx, s.ifaceName, true)
			return "", false
		case strings.HasPrefix(low, "do "):
			return s.execOperational(ctx, strings.TrimSpace(cmd[3:]))
		default:
			return "% Invalid input", false
		}
	}

	return s.execOperational(ctx, cmd)
}

func (s *eosCLISession) setInterfaceAdmin(ctx context.Context, name string, up bool) {
	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	for i := range st.Interfaces {
		if strings.EqualFold(st.Interfaces[i].Name, name) {
			st.Interfaces[i].AdminUp = up
			st.Interfaces[i].OperUp = up
			_ = s.twin.repo.Put(ctx, "state", "current", st)
			return
		}
	}
}

func (s *eosCLISession) execOperational(ctx context.Context, cmd string) (string, bool) {
	low := strings.ToLower(strings.TrimSpace(cmd))
	switch {
	case low == "exit" || low == "quit" || low == "logout":
		return "", true
	case low == "enable":
		s.enabled = true
		return "", false
	case low == "disable":
		s.enabled = false
		return "", false
	case low == "configure" || low == "configure terminal" || low == "conf t":
		s.enabled = true
		s.configMode = true
		s.ifaceName = ""
		return "", false
	case low == "terminal length 0" || strings.HasPrefix(low, "terminal "):
		return "Pagination disabled.", false
	case low == "write" || low == "write memory" || low == "copy running-config startup-config":
		return "Copy completed successfully.", false
	case low == "show version" || low == "show version detail":
		return s.twin.renderShowVersion(ctx), false
	case low == "show hostname":
		return s.twin.renderShowHostname(ctx), false
	case low == "show running-config" || low == "show running-config all" || low == "show startup-config":
		return s.twin.renderRunningConfig(ctx), false
	case low == "show interfaces" || low == "show interface":
		return s.twin.renderShowInterfaces(ctx), false
	case low == "show ip interface brief" || low == "show interfaces status":
		return s.twin.renderIPInterfaceBrief(ctx), false
	case low == "show ip route" || strings.HasPrefix(low, "show ip route "):
		return s.twin.renderIPRoute(ctx), false
	case low == "show vlan":
		return "VLAN  Name                             Status    Ports\n----- -------------------------------- --------- -------------------------------\n1     default                          active    Cpu, Et1\n10    Corp-Users                       active    Cpu, Et1", false
	case low == "show inventory":
		return s.twin.renderShowInventory(ctx), false
	case low == "show lldp neighbors":
		return "Last table change time   : 0:15:20 ago\nNumber of table inserts  : 1\nPort          Neighbor Device ID           Neighbor Port ID    TTL\n---------- -------------------------- ---------------------- ---\nEt49/1        spine-01.net.simverse        Ethernet1/1         120", false
	case low == "help" || low == "?":
		return "Commands: show version, show hostname, show running-config [all], show interfaces, show ip interface brief, show ip route, show vlan, show inventory, configure terminal, write memory, exit", false
	default:
		return "% Invalid input", false
	}
}

func (t *Twin) renderShowVersion(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	p := st.effectiveProfile()
	mem := p.MemoryKB
	if mem == 0 {
		mem = 8152412
	}
	free := (mem * 68) / 100
	uptime := time.Since(t.startedAt).Round(time.Second)

	return strings.Join([]string{
		fmt.Sprintf("Arista %s", st.Model),
		fmt.Sprintf("Hardware version: %s", st.HardwareRev),
		fmt.Sprintf("Serial number: %s", st.Serial),
		fmt.Sprintf("Hardware MAC address: %s", st.SystemMAC),
		fmt.Sprintf("System MAC address: %s", st.SystemMAC),
		"",
		fmt.Sprintf("Software image version: %s", st.effectiveVersion()),
		fmt.Sprintf("Architecture: %s", st.Architecture),
		fmt.Sprintf("Internal build version: %s-%s.%s", st.effectiveVersion(), st.effectiveBuild(), strings.ReplaceAll(st.effectiveVersion(), ".", "")),
		fmt.Sprintf("Internal build ID: simverse-eos-%s", st.effectiveBuild()),
		"Image format version: 3.0",
		"Image optimization: Default",
		"",
		fmt.Sprintf("Uptime: %s", uptime),
		fmt.Sprintf("Total memory: %d kB", mem),
		fmt.Sprintf("Free memory: %d kB", free),
	}, "\n")
}

func (t *Twin) renderShowHostname(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	return fmt.Sprintf("Hostname: %s\nFQDN:     %s", st.Hostname, t.hostname)
}

func (t *Twin) renderRunningConfig(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, "! Command: show running-config\n")
	fmt.Fprintf(&b, "! device: %s (%s, EOS-%s)\n!\n", st.Hostname, st.Model, st.effectiveVersion())
	b.WriteString("no aaa root\n!\n")
	b.WriteString("transceiver qsfp default-mode 4x10G\n!\n")
	fmt.Fprintf(&b, "hostname %s\n!\n", st.Hostname)
	fmt.Fprintf(&b, "snmp-server community %s ro\n!\n", st.effectiveCommunity())
	b.WriteString("spanning-tree mode mstp\n!\n")
	for _, iface := range st.Interfaces {
		fmt.Fprintf(&b, "interface %s\n", iface.Name)
		if iface.Description != "" {
			fmt.Fprintf(&b, "   description %s\n", iface.Description)
		}
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, "   ip address %s/%d\n", iface.IPAddress, plen)
		}
		if !iface.AdminUp {
			b.WriteString("   shutdown\n")
		}
		b.WriteString("!\n")
	}
	b.WriteString("ip routing\n!\n")
	for _, rt := range st.StaticRoutes {
		fmt.Fprintf(&b, "ip route %s %s\n", rt.Destination, rt.NextHop)
	}
	b.WriteString("!\nmanagement api http-commands\n   no shutdown\n!\nend")
	return b.String()
}

func (t *Twin) renderShowInterfaces(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	var b strings.Builder
	for _, iface := range st.Interfaces {
		adm := "up"
		if !iface.AdminUp {
			adm = "administratively down"
		}
		oper := "up (connected)"
		if !iface.OperUp {
			oper = "down (notconnect)"
		}
		fmt.Fprintf(&b, "%s is %s, line protocol is %s\n", iface.Name, adm, oper)
		fmt.Fprintf(&b, "  Hardware is Ethernet, address is %s (bia %s)\n", iface.MACAddress, iface.MACAddress)
		if iface.Description != "" {
			fmt.Fprintf(&b, "  Description: %s\n", iface.Description)
		}
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, "  Internet address is %s/%d\n", iface.IPAddress, plen)
		}
		fmt.Fprintf(&b, "  Ethernet MTU 9214 bytes, BW %s\n", iface.Speed)
		fmt.Fprintf(&b, "  Full-duplex, %s, auto negotiation: off\n", iface.Speed)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (t *Twin) renderIPInterfaceBrief(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	var b strings.Builder
	b.WriteString("Interface         IP Address           Status     Protocol         MTU\n")
	b.WriteString("----------------- -------------------- ---------- ------------ -------\n")
	for _, iface := range st.Interfaces {
		addr := "unassigned"
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			addr = fmt.Sprintf("%s/%d", iface.IPAddress, plen)
		}
		status := "up"
		if !iface.AdminUp {
			status = "admin down"
		}
		proto := "up"
		if !iface.OperUp {
			proto = "down"
		}
		fmt.Fprintf(&b, "%-17s %-20s %-10s %-12s %7d\n", iface.Name, addr, status, proto, 1500)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (t *Twin) renderIPRoute(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	var b strings.Builder
	b.WriteString("VRF: default\nCodes: C - connected, S - static, B - BGP\n\n")
	for _, rt := range st.StaticRoutes {
		fmt.Fprintf(&b, " S        %-18s [1/0] via %s, %s\n", rt.Destination, rt.NextHop, rt.Interface)
	}
	for _, iface := range st.Interfaces {
		if iface.IPAddress != "" {
			plen := iface.PrefixLen
			if plen == 0 {
				plen = 24
			}
			fmt.Fprintf(&b, " C        %s/%-10d is directly connected, %s\n", iface.IPAddress, plen, iface.Name)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (t *Twin) renderShowInventory(ctx context.Context) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return strings.Join([]string{
		"System has 1 chassis",
		fmt.Sprintf("  Chassis: %s", st.Model),
		fmt.Sprintf("    Serial Num: %s", st.Serial),
		fmt.Sprintf("    Hardware Rev: %s", st.HardwareRev),
	}, "\n")
}

// -----------------------------------------------------------------------------
// EOS Bash Shell Mode (e.g., cEOS / Bash-default user accounts)
// -----------------------------------------------------------------------------

type eosBashSession struct {
	twin *Twin
	user string
	host string
	env  map[string]string
}

func (s *eosBashSession) Banner() string { return "" }
func (s *eosBashSession) Prompt() string { return fmt.Sprintf("[%s@%s ~]$ ", s.user, s.host) }

func (s *eosBashSession) expandVars(input string) string {
	var out strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '$' && !inSingle && i+1 < len(input) {
			if input[i+1] == '{' {
				if end := strings.IndexByte(input[i+2:], '}'); end >= 0 {
					name := input[i+2 : i+2+end]
					out.WriteString(s.env[name])
					i = i + 2 + end
					continue
				}
			}
			j := i + 1
			for j < len(input) && (input[j] == '_' || (input[j] >= 'a' && input[j] <= 'z') || (input[j] >= 'A' && input[j] <= 'Z') || (input[j] >= '0' && input[j] <= '9')) {
				j++
			}
			if j > i+1 {
				name := input[i+1 : j]
				out.WriteString(s.env[name])
				i = j - 1
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.String()
}

func (s *eosBashSession) Exec(ctx context.Context, line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return "", false
	}

	// Support semicolon-separated POSIX command sequences (e.g. LANG=C; printf ...; cmd)
	parts := splitShellCommands(trimmed)
	var outputs []string
	for _, part := range parts {
		out, exit := s.execSingleBash(ctx, strings.TrimSpace(part))
		if out != "" {
			outputs = append(outputs, out)
		}
		if exit {
			return strings.Join(outputs, "\n"), true
		}
	}
	return strings.Join(outputs, "\n"), false
}

func splitShellCommands(line string) []string {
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
		if c == ';' {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	parts = append(parts, cur.String())
	return parts
}

func (s *eosBashSession) execSingleBash(ctx context.Context, cmd string) (string, bool) {
	if cmd == "" {
		return "", false
	}
	// Strip simple redirections like 2>/dev/null
	clean := strings.TrimSpace(strings.ReplaceAll(cmd, "2>/dev/null", ""))
	if clean == "" {
		return "", false
	}
	// Track variable assignments like LANG=C, TZ=UTC, or export FOO=bar.
	if strings.HasPrefix(clean, "export ") {
		rest := strings.TrimSpace(clean[7:])
		if idx := strings.Index(rest, "="); idx > 0 {
			if s.env == nil {
				s.env = map[string]string{}
			}
			s.env[strings.TrimSpace(rest[:idx])] = s.expandVars(strings.TrimSpace(rest[idx+1:]))
		}
		return "", false
	}
	if idx := strings.Index(clean, "="); idx > 0 && !strings.ContainsAny(clean[:idx], " \t") {
		if s.env == nil {
			s.env = map[string]string{}
		}
		s.env[strings.TrimSpace(clean[:idx])] = s.expandVars(strings.TrimSpace(clean[idx+1:]))
		return "", false
	}

	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	low := strings.ToLower(clean)
	switch {
	case low == "exit" || low == "logout":
		return "", true
	case clean == "uname -a":
		return fmt.Sprintf("Linux %s 5.10.165-1.el7.x86_64 #1 SMP Thu Feb 1 10:00:00 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux", st.Hostname), false
	case clean == "uname -s" || clean == "uname":
		return "Linux", false
	case clean == "uname -r":
		return "5.10.165-1.el7.x86_64", false
	case clean == "uname -m":
		return "x86_64", false
	case clean == "id":
		return fmt.Sprintf("uid=1000(%s) gid=100(eosadmin) groups=100(eosadmin)", s.user), false
	case clean == "whoami":
		return s.user, false
	case clean == "hostname":
		return st.Hostname, false
	case strings.HasPrefix(clean, "echo $SHELL |"):
		return "bash", false
	case strings.HasPrefix(clean, "echo "):
		return s.expandVars(strings.TrimSpace(clean[5:])), false
	case clean == "echo":
		return "", false
	case strings.HasPrefix(clean, "printf "):
		return evalSimplePrintf(strings.TrimSpace(clean[7:])), false
	case clean == "cat /etc/Eos-release":
		return fmt.Sprintf("Arista Networks EOS %s", st.effectiveVersion()), false
	case clean == "cat /mnt/flash/startup-config":
		return s.twin.renderRunningConfig(ctx), false
	case clean == "cat /etc/prefdl":
		return fmt.Sprintf("Sku: %s\nSerialNumber: %s\nSystemMacAddress: %s", st.Model, st.Serial, st.SystemMAC), false
	case strings.HasPrefix(clean, "cat "):
		path := strings.TrimSpace(clean[4:])
		return fmt.Sprintf("cat: %s: No such file or directory", path), false
	case strings.HasPrefix(clean, "Cli ") || strings.HasPrefix(clean, "FastCli "):
		if idx := strings.Index(clean, "-c "); idx >= 0 {
			inner := strings.Trim(strings.TrimSpace(clean[idx+3:]), `"'`)
			cli := &eosCLISession{twin: s.twin, user: s.user, host: s.host, enabled: true}
			return cli.Exec(ctx, inner)
		}
		return "", false
	default:
		fields := strings.Fields(clean)
		return fmt.Sprintf("bash: %s: command not found", fields[0]), false
	}
}

func evalSimplePrintf(argStr string) string {
	// Handles POSIX `printf "command_start_%s" "TOKEN"` used by automated shell wrappers.
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(argStr); i++ {
		c := argStr[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	if len(tokens) == 0 {
		return ""
	}
	format := strings.ReplaceAll(tokens[0], `\n`, "\n")
	if len(tokens) == 1 {
		return format
	}
	out := format
	for _, a := range tokens[1:] {
		out = strings.Replace(out, "%s", a, 1)
	}
	return out
}

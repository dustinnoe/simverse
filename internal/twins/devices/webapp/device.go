package webapp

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
	"sync/atomic"
	"time"

	"github.com/dustinnoe/simverse/internal/core"
	"github.com/dustinnoe/simverse/internal/store"
)

// Compile-time interface assertions.
var (
	_ core.DeviceTwin            = (*Twin)(nil)
	_ core.PortPolicyTwin        = (*Twin)(nil)
	_ core.CustomPortsTwin       = (*Twin)(nil)
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
)

// Twin simulates configurable web applications, reverse proxies, and middleware servers
// (Nginx, Apache/PHP/WordPress, IIS/ASP.NET, Apache Tomcat, Grafana, and Jenkins)
// over HTTP and HTTPS with custom headers, TLS policies, authentication, declarative routes,
// stateful profile APIs, and cross-twin telemetry emission.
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
	applianceCertCN string

	reqCount atomic.Uint64
}

// New creates a webapp device twin (default profile: nginx_app).
// When st is non-nil, mutable state is persisted in st.NewRepository("device:" + id).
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
func (t *Twin) Vendor() string   { return "webapp" }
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
	if st.Hostname == "" {
		shortHost := strings.SplitN(t.hostname, ".", 2)[0]
		if shortHost == "" {
			shortHost = t.id
		}
		st.Hostname = shortHost
	}
	if st.HTTPPort == 0 {
		st.HTTPPort = p.DefaultHTTP
	}
	if st.HTTPSPort == 0 {
		st.HTTPSPort = p.DefaultHTTPS
	}
	if st.ExtraHeaders == nil {
		st.ExtraHeaders = make(map[string]string)
	}
	if st.Sessions == nil {
		st.Sessions = make(map[string]SessionRecord)
	}
	if st.Routes == nil {
		st.Routes = make([]RouteConfig, 0)
	}
	return st
}

// ServiceEnabled implements core.PortPolicyTwin.
// Standard HTTPS (:443) is enabled when HTTPS is enabled and configured for port 443.
// Non-443 HTTPS ports and all HTTP ports are advertised through CustomPorts.
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		return st.isHTTPSEnabled() && st.effectiveHTTPSPort() == 443
	default:
		return false
	}
}

// CustomPorts implements core.CustomPortsTwin, advertising configured HTTP listeners,
// optional secondary HTTP ports (such as :8080 on nginx_app), and non-443 HTTPS ports.
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 3)
	seen := make(map[uint16]bool)

	if st.isHTTPEnabled() {
		hp := st.effectiveHTTPPort()
		if hp > 0 {
			ports = append(ports, core.CustomPort{Name: "http", Network: "http", Port: hp})
			seen[hp] = true
		}
		for _, ep := range st.ExtraHTTPPorts {
			if ep == 0 || seen[ep] {
				continue
			}
			ports = append(ports, core.CustomPort{
				Name:    fmt.Sprintf("http_%d", ep),
				Network: "http",
				Port:    ep,
			})
			seen[ep] = true
		}
	}

	if st.isHTTPSEnabled() {
		sp := st.effectiveHTTPSPort()
		if sp > 0 && sp != 443 && !seen[sp] {
			ports = append(ports, core.CustomPort{Name: "https", Network: "https", Port: sp})
			seen[sp] = true
		}
	}

	return ports
}

// HandleCustomHTTP implements core.CustomHTTPTwin for all declared HTTP and custom HTTPS ports.
func (t *Twin) HandleCustomHTTP(port uint16, w http.ResponseWriter, r *http.Request) {
	t.serveHTTP(port, w, r)
}

// HandleHTTP implements core.DeviceTwin for the standard HTTPS (:443) listener.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.serveHTTP(443, w, r)
}

// HandleSSH satisfies core.DeviceTwin; SSH is disabled on webapp device twins.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is not enabled on webapp device %s", t.id)
}

// HandleSNMP satisfies core.DeviceTwin; SNMP is disabled on webapp device twins.
func (t *Twin) HandleSNMP(_ context.Context, _ []byte) ([]byte, error) {
	return nil, fmt.Errorf("snmp is not enabled on webapp device %s", t.id)
}

// DeviceTLSConfig implements core.TLSCertTwin, honoring configured min_version
// ("1.0", "1.1", "1.2", "1.3") and optional self-signed appliance certificates
// with a configurable subject_cn.
func (t *Twin) DeviceTLSConfig(fallback *tls.Config) *tls.Config {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	minVer := parseTLSMinVersion(st.TLS.MinVersion)
	t.mu.Unlock()

	buildCfg := func(ver uint16) *tls.Config {
		cfg := &tls.Config{
			MinVersion: ver,
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				t.mu.Lock()
				cur := t.loadStateLocked(context.Background())
				useApp := cur.useApplianceCert()
				var cert *tls.Certificate
				var err error
				if useApp {
					cert, err = t.ensureApplianceCertLocked(cur)
				}
				t.mu.Unlock()

				if useApp {
					return cert, err
				}
				if fallback != nil && fallback.GetCertificate != nil {
					return fallback.GetCertificate(hello)
				}
				if fallback != nil && len(fallback.Certificates) > 0 {
					return &fallback.Certificates[0], nil
				}
				// Graceful fallback to self-signed cert if no CA fallback was provided.
				t.mu.Lock()
				cur = t.loadStateLocked(context.Background())
				cert, err = t.ensureApplianceCertLocked(cur)
				t.mu.Unlock()
				return cert, err
			},
		}
		if ver < tls.VersionTLS12 {
			cfg.CipherSuites = legacyAndStandardCipherSuites()
		}
		return cfg
	}

	root := buildCfg(minVer)
	root.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		t.mu.Lock()
		cur := t.loadStateLocked(context.Background())
		ver := parseTLSMinVersion(cur.TLS.MinVersion)
		t.mu.Unlock()
		return buildCfg(ver), nil
	}
	return root
}

func legacyAndStandardCipherSuites() []uint16 {
	var ids []uint16
	seen := make(map[uint16]bool)
	for _, cs := range tls.CipherSuites() {
		if !seen[cs.ID] {
			seen[cs.ID] = true
			ids = append(ids, cs.ID)
		}
	}
	for _, cs := range tls.InsecureCipherSuites() {
		if !seen[cs.ID] {
			seen[cs.ID] = true
			ids = append(ids, cs.ID)
		}
	}
	return ids
}

func (t *Twin) ensureApplianceCertLocked(st DeviceState) (*tls.Certificate, error) {
	cn := strings.TrimSpace(st.TLS.SubjectCN)
	if cn == "" {
		cn = t.hostname
	}
	if cn == "" {
		cn = st.Hostname
	}
	if t.applianceCert != nil && t.applianceCertCN == cn {
		return t.applianceCert, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate webapp cert key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()

	dnsNames := []string{cn}
	if t.hostname != "" && !strings.EqualFold(t.hostname, cn) {
		dnsNames = append(dnsNames, t.hostname)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{st.effectiveProfile().DisplayName},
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
	leaf, _ := x509.ParseCertificate(der)
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
	t.applianceCertCN = cn
	return t.applianceCert, nil
}

// Reset restores baseline state, clears persisted records, and triggers listener resync.
func (t *Twin) Reset(ctx context.Context) error {
	t.mu.Lock()
	if t.repo != nil {
		if err := t.repo.ClearTwin(ctx); err != nil {
			t.mu.Unlock()
			return err
		}
	}
	t.applianceCert = nil
	t.applianceCertCN = ""
	t.reqCount.Store(0)
	base := t.baselineState()
	err := t.saveStateLocked(ctx, base)
	hook := t.onServiceChange
	t.mu.Unlock()

	if err == nil && hook != nil {
		hook()
	}
	return err
}

// Seed hydrates the webapp twin with profile defaults and declarative scenario overrides.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	cfg, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(cfg.Profile)
	st := baselineStateForProfile(t.id, t.hostname, p)

	if cfg.Hostname != "" {
		st.Hostname = strings.TrimSpace(cfg.Hostname)
	}
	if cfg.ServerHeader != nil {
		st.ServerHeader = strPtr(*cfg.ServerHeader)
	}
	if cfg.PoweredBy != nil {
		st.PoweredBy = strPtr(*cfg.PoweredBy)
	}
	for k, v := range cfg.ExtraHeaders {
		if strings.TrimSpace(k) != "" {
			st.ExtraHeaders[k] = v
		}
	}
	if cfg.HTTPPort != nil && *cfg.HTTPPort > 0 {
		st.HTTPPort = *cfg.HTTPPort
	}
	if cfg.HTTPSPort != nil && *cfg.HTTPSPort > 0 {
		st.HTTPSPort = *cfg.HTTPSPort
	}
	if cfg.AltHTTPPort != nil && *cfg.AltHTTPPort > 0 {
		st.ExtraHTTPPorts = append(st.ExtraHTTPPorts, *cfg.AltHTTPPort)
	}
	for _, ep := range cfg.ExtraHTTPPorts {
		if ep > 0 {
			st.ExtraHTTPPorts = append(st.ExtraHTTPPorts, ep)
		}
	}
	if cfg.EnableHTTP != nil {
		st.EnableHTTP = boolPtr(*cfg.EnableHTTP)
	}
	if cfg.EnableHTTPS != nil {
		st.EnableHTTPS = boolPtr(*cfg.EnableHTTPS)
	}
	if cfg.AuthRequired != nil {
		st.AuthRequired = boolPtr(*cfg.AuthRequired)
	}
	if cfg.TLS != nil {
		st.TLS = *cfg.TLS
	}
	if len(cfg.Users) > 0 {
		users := make([]UserConfig, 0, len(cfg.Users))
		for _, u := range cfg.Users {
			u.Username = strings.TrimSpace(u.Username)
			if u.Username == "" {
				continue
			}
			if strings.TrimSpace(u.Role) == "" {
				u.Role = "user"
			}
			if u.DisplayName == "" {
				u.DisplayName = u.Username
			}
			if u.Email == "" {
				u.Email = u.Username + "@simverse.local"
			}
			users = append(users, u)
		}
		if len(users) > 0 {
			st.Users = users
		}
	}
	if len(cfg.Routes) > 0 {
		routes := make([]RouteConfig, 0, len(cfg.Routes))
		for _, rt := range cfg.Routes {
			rt = normalizeRoute(rt)
			if rt.Path != "" {
				routes = append(routes, rt)
			}
		}
		st.Routes = routes
	}
	if len(cfg.Dashboards) > 0 {
		nowStr := time.Now().UTC().Format(time.RFC3339)
		for i := range cfg.Dashboards {
			if cfg.Dashboards[i].ID == 0 {
				cfg.Dashboards[i].ID = i + 1
			}
			if cfg.Dashboards[i].UID == "" {
				cfg.Dashboards[i].UID = fmt.Sprintf("dash-%d", cfg.Dashboards[i].ID)
			}
			if cfg.Dashboards[i].Version == 0 {
				cfg.Dashboards[i].Version = 1
			}
			if cfg.Dashboards[i].UpdatedAt == "" {
				cfg.Dashboards[i].UpdatedAt = nowStr
			}
		}
		st.Dashboards = cfg.Dashboards
	}
	if len(cfg.Datasources) > 0 {
		for i := range cfg.Datasources {
			if cfg.Datasources[i].ID == 0 {
				cfg.Datasources[i].ID = i + 1
			}
			if cfg.Datasources[i].UID == "" {
				cfg.Datasources[i].UID = fmt.Sprintf("ds-%d", cfg.Datasources[i].ID)
			}
			if cfg.Datasources[i].Access == "" {
				cfg.Datasources[i].Access = "proxy"
			}
		}
		st.Datasources = cfg.Datasources
	}
	if len(cfg.Jobs) > 0 {
		for i := range cfg.Jobs {
			if cfg.Jobs[i].Color == "" {
				cfg.Jobs[i].Color = "blue"
			}
			if !cfg.Jobs[i].Buildable && len(cfg.Jobs[i].Builds) == 0 {
				cfg.Jobs[i].Buildable = true
			}
			maxNum := 0
			for _, b := range cfg.Jobs[i].Builds {
				if b.Number > maxNum {
					maxNum = b.Number
				}
			}
			if cfg.Jobs[i].NextBuildNumber <= maxNum {
				cfg.Jobs[i].NextBuildNumber = maxNum + 1
			}
		}
		st.Jobs = cfg.Jobs
	}
	if len(cfg.TomcatApps) > 0 {
		for i := range cfg.TomcatApps {
			if cfg.TomcatApps[i].Status == "" {
				cfg.TomcatApps[i].Status = "running"
			}
		}
		st.TomcatApps = cfg.TomcatApps
	}
	if len(cfg.WPPosts) > 0 {
		st.WPPosts = cfg.WPPosts
	}

	t.mu.Lock()
	t.applianceCert = nil
	t.applianceCertCN = ""
	err = t.saveStateLocked(ctx, st)
	hook := t.onServiceChange
	t.mu.Unlock()

	if err == nil && hook != nil {
		hook()
	}
	return err
}

func normalizeRoute(rt RouteConfig) RouteConfig {
	rt.Path = strings.TrimSpace(rt.Path)
	if rt.Path != "" && !strings.HasPrefix(rt.Path, "/") {
		rt.Path = "/" + rt.Path
	}
	rt.Method = strings.ToUpper(strings.TrimSpace(rt.Method))
	if rt.Status <= 0 {
		rt.Status = http.StatusOK
	}
	if rt.ContentType == "" {
		trimmed := strings.TrimSpace(rt.Body)
		switch {
		case strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "["):
			rt.ContentType = "application/json"
		case strings.HasPrefix(strings.ToLower(trimmed), "<!doctype html") || strings.HasPrefix(strings.ToLower(trimmed), "<html"):
			rt.ContentType = "text/html; charset=utf-8"
		default:
			rt.ContentType = "text/plain; charset=utf-8"
		}
	}
	return rt
}

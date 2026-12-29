package f5_bigip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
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

// Twin implements a profile-driven F5 BIG-IP / BIG-IQ (TMOS) network appliance twin
// supporting SSH (TMSH & Advanced Shell), HTTPS (TMUI Web Management + iControl REST API),
// SNMPv1/v2c (MIB-II + F5-BIGIP-SYSTEM-MIB), and optional self-signed appliance TLS certificates.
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

// New creates an F5 BIG-IP device twin (defaulting to BIG-IP Virtual Edition).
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
func (t *Twin) Vendor() string   { return "f5_bigip" }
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
// serves a self-signed F5 Networks appliance certificate.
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
		return nil, fmt.Errorf("generate f5 appliance key: %w", err)
	}
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate f5 cert serial: %w", err)
	}
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:         cn,
		Organization:       []string{"F5 Networks, Inc."},
		OrganizationalUnit: []string{st.Product},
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
		return nil, fmt.Errorf("create f5 appliance cert: %w", err)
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
	if st.AuthTokens == nil {
		st.AuthTokens = map[string]string{}
	}
	if st.Modules == nil {
		st.Modules = map[string]string{}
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

	modelHint := seed.MarketingName
	if modelHint == "" {
		modelHint = seed.Model
	}
	prof := InferProfile(seed.Profile, seed.Product, modelHint)
	st := t.baselineStateForProfile(prof)

	if seed.Product != "" {
		if strings.EqualFold(seed.Product, ProductBIGIQ) || strings.EqualFold(seed.Product, "bigiq") {
			st.Product = ProductBIGIQ
		} else {
			st.Product = ProductBIGIP
		}
	}
	if seed.Hostname != "" {
		st.Hostname = seed.Hostname
	}
	if seed.Platform != "" {
		st.Platform = seed.Platform
	}
	if modelHint != "" {
		st.MarketingName = modelHint
	}
	if seed.Version != "" {
		st.Version = seed.Version
	}
	if seed.Build != "" {
		st.Build = seed.Build
	}
	if seed.Edition != "" {
		st.Edition = seed.Edition
	}
	if seed.Hotfix != "" {
		st.Hotfix = seed.Hotfix
	}
	if seed.ChassisSerial != "" {
		st.ChassisSerial = seed.ChassisSerial
	} else if seed.Serial != "" {
		st.ChassisSerial = seed.Serial
	}
	if seed.FailoverState != "" {
		st.FailoverState = seed.FailoverState
	}
	if seed.SyncStatus != "" {
		st.SyncStatus = seed.SyncStatus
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
	if len(seed.Modules) > 0 {
		st.Modules = make(map[string]string, len(seed.Modules))
		for k, v := range seed.Modules {
			st.Modules[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	if len(seed.Pools) > 0 {
		st.Pools = append([]Pool(nil), seed.Pools...)
	}
	if len(seed.VirtualServers) > 0 {
		st.VirtualServers = append([]VirtualServer(nil), seed.VirtualServers...)
	}
	if len(seed.SelfIPs) > 0 {
		st.SelfIPs = append([]SelfIP(nil), seed.SelfIPs...)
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
			if iface.MACAddress == "" {
				iface.MACAddress = deterministicMAC(t.id, iface.Index)
			}
			ifaces[i] = iface
		}
		st.Interfaces = ifaces
	}
	if len(seed.RPMPackages) > 0 {
		st.RPMPackages = append([]string(nil), seed.RPMPackages...)
	} else {
		st.RPMPackages = defaultRPMPackages(st.Product, st.Version, st.Build)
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
		if seed.SSH.DefaultShell != "" {
			st.SSH.DefaultShell = seed.SSH.DefaultShell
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
// HTTPS Management WebUI (TMUI) + iControl REST API (:443 / :80)
// -----------------------------------------------------------------------------

func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == "/":
		t.handleTMUIRoot(w, r)
	case path == "/tmui/login.jsp" || path == "/tmui/tmui/login/welcome.jsp":
		t.handleTMUILogin(w, r)
	case path == "/tmui/Control/jspmap/tmui/system/device/properties_general.jsp":
		t.handleTMUIProperties(w, r)
	case path == "/mgmt/shared/authn/login":
		t.handleRESTAuthLogin(w, r)
	case strings.HasPrefix(path, "/mgmt/tm/"):
		t.handleIConREST(w, r)
	case path == "/status" || path == "/healthz":
		t.handleStatusJSON(w, r)
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE html>
<html><head><title>404 Not Found</title></head>
<body><h1>Not Found</h1><p>The requested resource was not found on this server.</p></body></html>`))
	}
}

func (t *Twin) handleTMUIRoot(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Location", "/tmui/login.jsp")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusFound)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html><head><title>%s&reg; - Redirect</title></head>
<body><p>Redirecting to <a href="/tmui/login.jsp">/tmui/login.jsp</a>.</p></body></html>`, st.Product)
}

func (t *Twin) handleTMUILogin(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head>
<title>%s&reg; - %s</title>
</head>
<body>
<div id="login-container">
  <h1>%s Configuration Utility</h1>
  <p>%s (%s)</p>
  <form method="post" action="/tmui/logmein.html" name="loginform">
    <input type="hidden" name="welcome" value="tmui/tmui/login/welcome.jsp" />
    <label>Username <input type="text" name="username" /></label>
    <label>Password <input type="password" name="passwd" /></label>
    <button type="submit">Log in</button>
  </form>
</div>
</body>
</html>`, st.Product, st.Hostname, st.Product, st.MarketingName, st.Hostname)
}

func (t *Twin) handleTMUIProperties(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head><title>%s %s Build %s (%s)</title></head>
<body title="%s %s Build %s">
<h1>System General Properties</h1>
<dl>
  <dt>Product</dt><dd>%s</dd>
  <dt>Version</dt><dd>%s</dd>
  <dt>Build</dt><dd>%s</dd>
  <dt>Edition</dt><dd>%s</dd>
  <dt>Hostname</dt><dd>%s</dd>
  <dt>Chassis Serial</dt><dd>%s</dd>
</dl>
</body>
</html>`, st.Product, st.Version, st.Build, st.Hostname,
		st.Product, st.Version, st.Build,
		st.Product, st.Version, st.Build, st.Edition, st.Hostname, st.ChassisSerial)
}

func (t *Twin) handleRESTAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username          string `json:"username"`
		Password          string `json:"password"`
		LoginProviderName string `json:"loginProviderName"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"code":400,"message":"invalid JSON payload"}`, http.StatusBadRequest)
		return
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	if req.Username != st.Username || req.Password != st.Password {
		t.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"Authentication failed."}`))
		return
	}
	var tokBytes [16]byte
	_, _ = rand.Read(tokBytes[:])
	token := strings.ToUpper(hex.EncodeToString(tokBytes[:]))
	st.AuthTokens[token] = req.Username
	_ = t.repo.Put(r.Context(), "state", "current", st)
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"username": req.Username,
		"token": map[string]any{
			"token":   token,
			"name":    token,
			"timeout": 1200,
			"user":    map[string]string{"link": "https://localhost/mgmt/shared/authz/users/" + req.Username},
		},
	})
}

func (t *Twin) authenticateREST(r *http.Request, st DeviceState) bool {
	if tok := strings.TrimSpace(r.Header.Get("X-F5-Auth-Token")); tok != "" {
		if _, ok := st.AuthTokens[tok]; ok {
			return true
		}
	}
	if user, pass, ok := r.BasicAuth(); ok {
		return user == st.Username && pass == st.Password
	}
	return false
}

func (t *Twin) handleIConREST(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !t.authenticateREST(r, st) {
		w.Header().Set("WWW-Authenticate", `Basic realm="BIG-IP iControl REST"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":401,"message":"Authorization failed: no user authentication header or token."}`))
		return
	}

	w.Header().Set("Content-Type", "application/json")
	path := strings.TrimSuffix(r.URL.Path, "/")

	switch {
	case path == "/mgmt/tm/sys/version":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind":     "tm:sys:version:versionstats",
			"selfLink": fmt.Sprintf("https://localhost/mgmt/tm/sys/version?ver=%s", st.Version),
			"entries": map[string]any{
				"https://localhost/mgmt/tm/sys/version/0": map[string]any{
					"nestedStats": map[string]any{
						"entries": map[string]any{
							"Build":   map[string]string{"description": st.Build},
							"Date":    map[string]string{"description": "Wed May 15 14:22:10 PDT 2024"},
							"Edition": map[string]string{"description": st.Edition},
							"Product": map[string]string{"description": st.Product},
							"Title":   map[string]string{"description": "Main Package"},
							"Version": map[string]string{"description": st.Version},
						},
					},
				},
			},
		})

	case path == "/mgmt/tm/sys/hardware":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind": "tm:sys:hardware:hardwarestats",
			"entries": map[string]any{
				"https://localhost/mgmt/tm/sys/hardware/platform": map[string]any{
					"nestedStats": map[string]any{
						"entries": map[string]any{
							"marketingName":   map[string]string{"description": st.MarketingName},
							"name":            map[string]string{"description": st.Platform},
							"chassisSerial":   map[string]string{"description": st.ChassisSerial},
							"baseMacAddress":  map[string]string{"description": st.BaseMAC},
							"biosRevision":    map[string]string{"description": "F5-SIM-2.0"},
						},
					},
				},
			},
		})

	case path == "/mgmt/tm/sys/provision":
		names := sortedModuleNames(st.Modules)
		items := make([]map[string]any, 0, len(names))
		for _, m := range names {
			items = append(items, map[string]any{
				"kind":     "tm:sys:provision:provisionstate",
				"name":     m,
				"fullPath": m,
				"level":    st.Modules[m],
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind":  "tm:sys:provision:provisioncollectionstate",
			"items": items,
		})

	case path == "/mgmt/tm/ltm/virtual":
		if r.Method == http.MethodPost {
			t.handleCreateVirtualREST(w, r)
			return
		}
		items := make([]map[string]any, 0, len(st.VirtualServers))
		for _, vs := range st.VirtualServers {
			items = append(items, virtualServerToREST(vs))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind":  "tm:ltm:virtual:virtualcollectionstate",
			"items": items,
		})

	case strings.HasPrefix(path, "/mgmt/tm/ltm/virtual/"):
		name := normalizeRESTItemName(strings.TrimPrefix(path, "/mgmt/tm/ltm/virtual/"))
		t.handleSingleVirtualREST(w, r, name)

	case path == "/mgmt/tm/ltm/pool":
		if r.Method == http.MethodPost {
			t.handleCreatePoolREST(w, r)
			return
		}
		items := make([]map[string]any, 0, len(st.Pools))
		for _, pool := range st.Pools {
			items = append(items, poolToREST(pool))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"kind":  "tm:ltm:pool:poolcollectionstate",
			"items": items,
		})

	case strings.HasPrefix(path, "/mgmt/tm/ltm/pool/"):
		rest := strings.TrimPrefix(path, "/mgmt/tm/ltm/pool/")
		if strings.HasSuffix(rest, "/members") {
			poolName := normalizeRESTItemName(strings.TrimSuffix(rest, "/members"))
			t.handlePoolMembersREST(w, r, poolName)
			return
		}
		poolName := normalizeRESTItemName(rest)
		t.handleSinglePoolREST(w, r, poolName)

	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    404,
			"message": fmt.Sprintf("Object not found: %s", path),
		})
	}
}

func normalizeRESTItemName(raw string) string {
	// iControl REST encodes "/Common/foo" as "~Common~foo".
	raw = strings.ReplaceAll(raw, "~", "/")
	if idx := strings.LastIndex(raw, "/"); idx >= 0 {
		return raw[idx+1:]
	}
	return raw
}

func virtualServerToREST(vs VirtualServer) map[string]any {
	part := vs.Partition
	if part == "" {
		part = "Common"
	}
	return map[string]any{
		"kind":        "tm:ltm:virtual:virtualstate",
		"name":        vs.Name,
		"partition":   part,
		"fullPath":    fmt.Sprintf("/%s/%s", part, vs.Name),
		"destination": vs.Destination,
		"pool":        vs.Pool,
		"enabled":     vs.Enabled,
		"disabled":    !vs.Enabled,
		"description": vs.Description,
	}
}

func poolToREST(p Pool) map[string]any {
	part := p.Partition
	if part == "" {
		part = "Common"
	}
	return map[string]any{
		"kind":              "tm:ltm:pool:poolstate",
		"name":              p.Name,
		"partition":         part,
		"fullPath":          fmt.Sprintf("/%s/%s", part, p.Name),
		"loadBalancingMode": p.LBMode,
		"monitor":           p.Monitor,
	}
}

func (t *Twin) handleCreateVirtualREST(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name        string `json:"name"`
		Partition   string `json:"partition"`
		Destination string `json:"destination"`
		Pool        string `json:"pool"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":400,"message":"virtual server name is required"}`))
		return
	}
	if body.Partition == "" {
		body.Partition = "Common"
	}
	vs := VirtualServer{
		Name:        body.Name,
		Partition:   body.Partition,
		Destination: body.Destination,
		Pool:        body.Pool,
		Enabled:     true,
		Description: body.Description,
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	st.VirtualServers = append(st.VirtualServers, vs)
	_ = t.repo.Put(r.Context(), "state", "current", st)
	t.mu.Unlock()
	_ = json.NewEncoder(w).Encode(virtualServerToREST(vs))
}

func (t *Twin) handleSingleVirtualREST(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, vs := range st.VirtualServers {
		if strings.EqualFold(vs.Name, name) {
			idx = i
			break
		}
	}
	if idx == -1 {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 404, "message": "virtual server not found"})
		return
	}
	switch r.Method {
	case http.MethodDelete:
		st.VirtualServers = append(st.VirtualServers[:idx], st.VirtualServers[idx+1:]...)
		_ = t.repo.Put(r.Context(), "state", "current", st)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	case http.MethodPatch, http.MethodPut:
		var patch map[string]any
		if err := json.NewDecoder(r.Body).Decode(&patch); err == nil {
			if v, ok := patch["enabled"].(bool); ok {
				st.VirtualServers[idx].Enabled = v
			}
			if v, ok := patch["disabled"].(bool); ok {
				st.VirtualServers[idx].Enabled = !v
			}
			if v, ok := patch["pool"].(string); ok {
				st.VirtualServers[idx].Pool = v
			}
			if v, ok := patch["description"].(string); ok {
				st.VirtualServers[idx].Description = v
			}
			_ = t.repo.Put(r.Context(), "state", "current", st)
		}
		_ = json.NewEncoder(w).Encode(virtualServerToREST(st.VirtualServers[idx]))
	default:
		_ = json.NewEncoder(w).Encode(virtualServerToREST(st.VirtualServers[idx]))
	}
}

func (t *Twin) handleCreatePoolREST(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name      string       `json:"name"`
		Partition string       `json:"partition"`
		LBMode    string       `json:"loadBalancingMode"`
		Monitor   string       `json:"monitor"`
		Members   []PoolMember `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":400,"message":"pool name is required"}`))
		return
	}
	if body.Partition == "" {
		body.Partition = "Common"
	}
	if body.LBMode == "" {
		body.LBMode = "round-robin"
	}
	for i := range body.Members {
		if body.Members[i].State == "" {
			body.Members[i].State = "up"
		}
	}
	pool := Pool{
		Name:      body.Name,
		Partition: body.Partition,
		LBMode:    body.LBMode,
		Monitor:   body.Monitor,
		Members:   body.Members,
	}
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	st.Pools = append(st.Pools, pool)
	_ = t.repo.Put(r.Context(), "state", "current", st)
	t.mu.Unlock()
	_ = json.NewEncoder(w).Encode(poolToREST(pool))
}

func (t *Twin) handleSinglePoolREST(w http.ResponseWriter, r *http.Request, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.loadStateLocked(r.Context())
	idx := -1
	for i, p := range st.Pools {
		if strings.EqualFold(p.Name, name) {
			idx = i
			break
		}
	}
	if idx == -1 {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": 404, "message": "pool not found"})
		return
	}
	if r.Method == http.MethodDelete {
		st.Pools = append(st.Pools[:idx], st.Pools[idx+1:]...)
		_ = t.repo.Put(r.Context(), "state", "current", st)
		_, _ = w.Write([]byte(`{}`))
		return
	}
	_ = json.NewEncoder(w).Encode(poolToREST(st.Pools[idx]))
}

func (t *Twin) handlePoolMembersREST(w http.ResponseWriter, r *http.Request, poolName string) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	for _, p := range st.Pools {
		if strings.EqualFold(p.Name, poolName) {
			items := make([]map[string]any, 0, len(p.Members))
			for _, m := range p.Members {
				items = append(items, map[string]any{
					"kind":    "tm:ltm:pool:members:membersstate",
					"name":    m.Name,
					"address": m.Address,
					"state":   m.State,
				})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"kind":  "tm:ltm:pool:members:memberscollectionstate",
				"items": items,
			})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": 404, "message": "pool not found"})
}

func (t *Twin) handleStatusJSON(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":              t.id,
		"vendor":          "f5_bigip",
		"profile":         st.Profile,
		"product":         st.Product,
		"ip":              t.ip.String(),
		"hostname":        t.hostname,
		"platform":        st.Platform,
		"marketing_name":  st.MarketingName,
		"version":         st.Version,
		"build":           st.Build,
		"edition":         st.Edition,
		"chassis_serial":  st.ChassisSerial,
		"modules":         st.Modules,
		"virtual_servers": st.VirtualServers,
		"pools":           st.Pools,
		"interfaces":      st.Interfaces,
	})
}

// -----------------------------------------------------------------------------
// SNMPv1/v2c Responder (:161/udp) — MIB-II + F5-BIGIP-SYSTEM-MIB
// -----------------------------------------------------------------------------

func (t *Twin) HandleSNMP(ctx context.Context, raw []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	return snmpserver.ServePDU(raw, st.effectiveCommunity(), t.buildMIB(st))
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
	sysContact := st.SNMP.SysContact
	if sysContact == "" {
		sysContact = "netops@simverse.local"
	}
	sysLocation := st.SNMP.SysLocation
	if sysLocation == "" {
		sysLocation = "Simverse Lab Rack 2"
	}

	mib := map[string]gosnmp.SnmpPDU{
		// MIB-II system group
		"1.3.6.1.2.1.1.1.0": {
			Name:  ".1.3.6.1.2.1.1.1.0",
			Type:  gosnmp.OctetString,
			Value: fmt.Sprintf("Linux %s 3.10.0-862.14.4.el7.ve.x86_64 #1 SMP x86_64 %s %s %s", st.Hostname, st.Product, st.Version, st.MarketingName),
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
			Value: 72,
		},
		"1.3.6.1.2.1.2.1.0": {
			Name:  ".1.3.6.1.2.1.2.1.0",
			Type:  gosnmp.Integer,
			Value: len(st.Interfaces),
		},
		// F5-BIGIP-SYSTEM-MIB (enterprise 3375)
		"1.3.6.1.4.1.3375.2.1.3.3.3.0": { // sysGeneralChassisSerialNum
			Name:  ".1.3.6.1.4.1.3375.2.1.3.3.3.0",
			Type:  gosnmp.OctetString,
			Value: st.ChassisSerial,
		},
		"1.3.6.1.4.1.3375.2.1.3.5.1.0": { // sysPlatformInfoName
			Name:  ".1.3.6.1.4.1.3375.2.1.3.5.1.0",
			Type:  gosnmp.OctetString,
			Value: st.Platform,
		},
		"1.3.6.1.4.1.3375.2.1.3.5.2.0": { // sysPlatformInfoMarketingName
			Name:  ".1.3.6.1.4.1.3375.2.1.3.5.2.0",
			Type:  gosnmp.OctetString,
			Value: st.MarketingName,
		},
		"1.3.6.1.4.1.3375.2.1.4.1.0": { // sysProductName
			Name:  ".1.3.6.1.4.1.3375.2.1.4.1.0",
			Type:  gosnmp.OctetString,
			Value: st.Product,
		},
		"1.3.6.1.4.1.3375.2.1.4.2.0": { // sysProductVersion
			Name:  ".1.3.6.1.4.1.3375.2.1.4.2.0",
			Type:  gosnmp.OctetString,
			Value: st.Version,
		},
		"1.3.6.1.4.1.3375.2.1.4.3.0": { // sysProductBuild
			Name:  ".1.3.6.1.4.1.3375.2.1.4.3.0",
			Type:  gosnmp.OctetString,
			Value: st.Build,
		},
		"1.3.6.1.4.1.3375.2.1.4.4.0": { // sysProductEdition
			Name:  ".1.3.6.1.4.1.3375.2.1.4.4.0",
			Type:  gosnmp.OctetString,
			Value: st.Edition,
		},
	}

	for _, iface := range st.Interfaces {
		status := 2
		if iface.AdminUp {
			status = 1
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

// -----------------------------------------------------------------------------
// SSH CLI (:22) — TMOS Shell (tmsh) + Advanced Shell (bash)
// -----------------------------------------------------------------------------

func (t *Twin) HandleSSH(ctx context.Context, conn net.Conn) error {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	serverVer := st.SSH.ServerVersion
	if serverVer == "" {
		serverVer = "SSH-2.0-OpenSSH_7.4"
	}

	opts := sshserver.ServerOptions{
		ServerVersion: serverVer,
		RawExec:       true,
		NoClientAuth:  st.Username == "" && st.Password == "",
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
		return &tmosSession{
			twin:     t,
			user:     user,
			host:     st.Hostname,
			bashMode: st.effectiveShell() == "bash",
		}
	})
}

type tmosSession struct {
	twin     *Twin
	user     string
	host     string
	bashMode bool
	vars     map[string]string
	lastExit uint32
}

func (s *tmosSession) Banner() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	if st.SSH.Banner != "" {
		return st.SSH.Banner
	}
	return fmt.Sprintf("Last login: %s from 10.10.254.2\n%s %s (%s)",
		time.Now().UTC().Format("Mon Jan _2 15:04:05 2006"), st.Product, st.Version, st.MarketingName)
}

func (s *tmosSession) Prompt() string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(context.Background())
	s.twin.mu.Unlock()
	if s.bashMode {
		return fmt.Sprintf("[%s@%s:%s:%s] ~ # ", s.user, st.Hostname, st.FailoverState, st.SyncStatus)
	}
	return fmt.Sprintf("%s@(%s)(cfg-sync %s)(%s)(/Common)(tmos)# ", s.user, st.Hostname, st.SyncStatus, st.FailoverState)
}

func (s *tmosSession) Exec(ctx context.Context, line string) (string, bool) {
	stdout, stderr, _, exit := s.ExecDetailed(ctx, line)
	if stderr != "" {
		if stdout != "" {
			return stdout + "\n" + stderr, exit
		}
		return stderr, exit
	}
	return stdout, exit
}

// ExecDetailed implements sshserver.DetailedSessionHandler so TMSH and Bash return
// proper stdout/stderr separation and RFC 4254 exit status codes.
func (s *tmosSession) ExecDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", 0, false
	}
	if s.bashMode {
		return s.execBashScript(ctx, line)
	}
	return s.execTMSHDetailed(ctx, line)
}

func (s *tmosSession) execTMSHDetailed(ctx context.Context, line string) (string, string, uint32, bool) {
	// Strip optional leading "tmsh " prefix when invoked via SSH exec or scripts.
	norm := strings.TrimSpace(line)
	if strings.HasPrefix(strings.ToLower(norm), "tmsh ") {
		norm = strings.TrimSpace(norm[len("tmsh "):])
	}
	lower := strings.ToLower(norm)

	// Handle "bash -c ..." or "run util bash -c ..."
	if strings.HasPrefix(lower, "bash -c ") || strings.HasPrefix(lower, "run util bash -c ") {
		cmdStr := norm
		if idx := strings.Index(lower, "-c "); idx >= 0 {
			cmdStr = strings.TrimSpace(norm[idx+3:])
			cmdStr = strings.Trim(cmdStr, `"'`)
		}
		stdout, stderr, code, _ := s.execBashScript(ctx, cmdStr)
		return stdout, stderr, code, false
	}

	switch {
	case lower == "quit" || lower == "exit":
		return "", "", 0, true
	case lower == "bash" || lower == "run util bash":
		s.bashMode = true
		return "", "", 0, false
	case lower == "show sys version" || lower == "show /sys version":
		return s.renderShowSysVersion(ctx), "", 0, false
	case lower == "list sys provision" || lower == "list /sys provision":
		return s.renderListSysProvision(ctx), "", 0, false
	case lower == "show sys hardware" || lower == "show /sys hardware":
		return s.renderShowSysHardware(ctx), "", 0, false
	case lower == "show sys failover" || lower == "show /sys failover" || lower == "show cm failover-status":
		return s.renderShowFailover(ctx), "", 0, false
	case lower == "show sys clock" || lower == "show /sys clock":
		return fmt.Sprintf("Sys::Clock\n--------------------------------------\n%s", time.Now().UTC().Format("Mon Jan 02 15:04:05 UTC 2006")), "", 0, false
	case lower == "list ltm virtual" || lower == "list /ltm virtual":
		return s.renderListVirtuals(ctx), "", 0, false
	case lower == "show ltm virtual" || lower == "show /ltm virtual":
		return s.renderShowVirtuals(ctx), "", 0, false
	case lower == "list ltm pool" || lower == "list /ltm pool":
		return s.renderListPools(ctx), "", 0, false
	case lower == "show ltm pool" || lower == "show /ltm pool":
		return s.renderShowPools(ctx), "", 0, false
	case lower == "list net self" || lower == "list /net self":
		return s.renderListSelfIPs(ctx), "", 0, false
	case lower == "show net interface" || lower == "show /net interface":
		return s.renderShowNetInterfaces(ctx), "", 0, false
	case lower == "save sys config" || lower == "save /sys config":
		return "Saving running configuration...\n  /config/bigip.conf\n  /config/bigip_base.conf\n  /config/bigip_user.conf", "", 0, false
	case strings.HasPrefix(lower, "modify ltm virtual ") || strings.HasPrefix(lower, "modify /ltm virtual "):
		if errMsg := s.execModifyVirtual(ctx, norm); errMsg != "" {
			return "", errMsg, 1, false
		}
		return "", "", 0, false
	case strings.HasPrefix(lower, "modify sys provision ") || strings.HasPrefix(lower, "modify /sys provision "):
		if errMsg := s.execModifyProvision(ctx, norm); errMsg != "" {
			return "", errMsg, 1, false
		}
		return "", "", 0, false
	default:
		return "", fmt.Sprintf("Syntax Error: unexpected argument %q", norm), 1, false
	}
}

func (s *tmosSession) renderShowSysVersion(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	lines := []string{
		"Sys::Version",
		"Main Package",
		fmt.Sprintf("  Product     %s", st.Product),
		fmt.Sprintf("  Version     %s", st.Version),
		fmt.Sprintf("  Build       %s", st.Build),
		fmt.Sprintf("  Edition     %s", st.Edition),
		"  Date        Wed May 15 14:22:10 PDT 2024",
	}
	if strings.TrimSpace(st.Hotfix) != "" {
		lines = append(lines,
			"",
			"Hotfix List",
			"ID       Status     Title",
			"-----------------------------------------------",
			fmt.Sprintf("%-8s installed  Hotfix %s", st.Hotfix, st.Hotfix),
		)
	}
	return strings.Join(lines, "\n")
}

func (s *tmosSession) renderDotVersionFile(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		fmt.Sprintf("Product: %s", st.Product),
		fmt.Sprintf("Version: %s", st.Version),
		fmt.Sprintf("Build: %s", st.Build),
		fmt.Sprintf("Sequence: %s-%s.0", st.Version, st.Build),
		fmt.Sprintf("BaseBuild: %s", st.Build),
		fmt.Sprintf("Edition: %s", st.Edition),
		"Date: Wed May 15 14:22:10 PDT 2024",
		"Built: 240515142210",
		"Changelist: 4012345",
		"JobID: 1456789",
	}, "\n")
}

func (s *tmosSession) renderListSysProvision(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	names := sortedModuleNames(st.Modules)
	var b strings.Builder
	for _, m := range names {
		lvl := st.Modules[m]
		if lvl == "" || lvl == "none" {
			fmt.Fprintf(&b, "sys provision %s { }\n", m)
			continue
		}
		fmt.Fprintf(&b, "sys provision %s {\n    level %s\n}\n", m, lvl)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) renderShowSysHardware(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	return strings.Join([]string{
		"Platform",
		fmt.Sprintf("  Name           %s", st.MarketingName),
		fmt.Sprintf("  BIOS Revision  F5-SIM-2.0"),
		fmt.Sprintf("  Base MAC       %s", st.BaseMAC),
		"",
		"System Information",
		fmt.Sprintf("  Type                       %s", st.Platform),
		fmt.Sprintf("  Chassis Serial             %s", st.ChassisSerial),
		"  Level 200/400 Part         200-0420-01 REV A",
		"  Switchboard Serial         f5-sb-0001",
		"  Host Board Serial          f5-hb-0001",
	}, "\n")
}

func (s *tmosSession) renderShowFailover(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()
	return fmt.Sprintf("Failover %s for 1d 04:12:00", strings.ToLower(st.FailoverState))
}

func (s *tmosSession) renderListVirtuals(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	for _, vs := range st.VirtualServers {
		fmt.Fprintf(&b, "ltm virtual %s {\n", vs.Name)
		if vs.Description != "" {
			fmt.Fprintf(&b, "    description \"%s\"\n", vs.Description)
		}
		if vs.Destination != "" {
			fmt.Fprintf(&b, "    destination %s\n", vs.Destination)
		}
		if !vs.Enabled {
			b.WriteString("    disabled\n")
		}
		if vs.Pool != "" {
			fmt.Fprintf(&b, "    pool %s\n", vs.Pool)
		}
		if len(vs.Profiles) > 0 {
			b.WriteString("    profiles {\n")
			for _, p := range vs.Profiles {
				fmt.Fprintf(&b, "        %s { }\n", p)
			}
			b.WriteString("    }\n")
		}
		b.WriteString("}\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) renderShowVirtuals(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	for _, vs := range st.VirtualServers {
		avail := "available"
		state := "enabled"
		if !vs.Enabled {
			avail = "offline"
			state = "disabled"
		}
		fmt.Fprintf(&b, "------------------------------------------------------------------\n")
		fmt.Fprintf(&b, "Ltm::Virtual Server: %s\n", vs.Name)
		fmt.Fprintf(&b, "------------------------------------------------------------------\n")
		fmt.Fprintf(&b, "Status\n  Availability     : %s\n  State            : %s\n  Destination      : %s\n  Pool             : %s\n",
			avail, state, vs.Destination, vs.Pool)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) renderListPools(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	for _, p := range st.Pools {
		fmt.Fprintf(&b, "ltm pool %s {\n", p.Name)
		if p.LBMode != "" {
			fmt.Fprintf(&b, "    load-balancing-mode %s\n", p.LBMode)
		}
		if len(p.Members) > 0 {
			b.WriteString("    members {\n")
			for _, m := range p.Members {
				fmt.Fprintf(&b, "        %s {\n            address %s\n            state %s\n        }\n", m.Name, m.Address, m.State)
			}
			b.WriteString("    }\n")
		}
		if p.Monitor != "" {
			fmt.Fprintf(&b, "    monitor %s\n", p.Monitor)
		}
		b.WriteString("}\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) renderShowPools(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	for _, p := range st.Pools {
		fmt.Fprintf(&b, "------------------------------------------------------------------\n")
		fmt.Fprintf(&b, "Ltm::Pool: %s\n", p.Name)
		fmt.Fprintf(&b, "------------------------------------------------------------------\n")
		for _, m := range p.Members {
			fmt.Fprintf(&b, "  | Ltm::Pool Member: %s (%s) — %s\n", m.Name, m.Address, m.State)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) renderListSelfIPs(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	for _, sip := range st.SelfIPs {
		fmt.Fprintf(&b, "net self %s {\n    address %s\n    traffic-group %s\n    vlan %s\n}\n",
			sip.Name, sip.Address, sip.TrafficGroup, sip.VLAN)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) renderShowNetInterfaces(ctx context.Context) string {
	s.twin.mu.Lock()
	st := s.twin.loadStateLocked(ctx)
	s.twin.mu.Unlock()

	var b strings.Builder
	b.WriteString("-------------------------------------------------------------\n")
	b.WriteString("Net::Interface\n")
	b.WriteString("Name   Status   MAC Address        IP Address\n")
	b.WriteString("-------------------------------------------------------------\n")
	for _, iface := range st.Interfaces {
		status := "down"
		if iface.AdminUp {
			status = "up"
		}
		fmt.Fprintf(&b, "%-6s %-8s %-18s %s\n", iface.Name, status, iface.MACAddress, iface.IPAddress)
	}
	return strings.TrimRight(b.String(), "\n")
}

func (s *tmosSession) execModifyVirtual(ctx context.Context, line string) string {
	fields := strings.Fields(line)
	// modify [/]ltm virtual <name> enabled|disabled
	if len(fields) < 5 {
		return "Syntax Error: expected 'modify ltm virtual <name> <enabled|disabled>'"
	}
	name := normalizeRESTItemName(fields[3])
	action := strings.ToLower(fields[4])

	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	for i := range st.VirtualServers {
		if strings.EqualFold(st.VirtualServers[i].Name, name) {
			switch action {
			case "disabled":
				st.VirtualServers[i].Enabled = false
			case "enabled":
				st.VirtualServers[i].Enabled = true
			default:
				return fmt.Sprintf("Syntax Error: unknown attribute %q", action)
			}
			_ = s.twin.repo.Put(ctx, "state", "current", st)
			return ""
		}
	}
	return fmt.Sprintf("01020036:3: The requested Virtual Server (/Common/%s) was not found.", name)
}

func (s *tmosSession) execModifyProvision(ctx context.Context, line string) string {
	fields := strings.Fields(line)
	// modify [/]sys provision <module> level <nominal|minimum|dedicated|none>
	if len(fields) < 6 || !strings.EqualFold(fields[4], "level") {
		return "Syntax Error: expected 'modify sys provision <module> level <nominal|minimum|dedicated|none>'"
	}
	mod := strings.ToLower(fields[3])
	lvl := strings.ToLower(fields[5])
	switch lvl {
	case "nominal", "minimum", "dedicated", "none":
	default:
		return fmt.Sprintf("Syntax Error: invalid provisioning level %q", lvl)
	}
	s.twin.mu.Lock()
	defer s.twin.mu.Unlock()
	st := s.twin.loadStateLocked(ctx)
	if st.Modules == nil {
		st.Modules = map[string]string{}
	}
	st.Modules[mod] = lvl
	_ = s.twin.repo.Put(ctx, "state", "current", st)
	return ""
}

func sortedModuleNames(mods map[string]string) []string {
	out := make([]string, 0, len(mods))
	for k := range mods {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

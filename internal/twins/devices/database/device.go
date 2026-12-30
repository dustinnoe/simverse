package database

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
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
)

// Twin simulates database, search, and cache servers (PostgreSQL 16.4, MySQL 8.0.39,
// Redis 7.4.1, Elasticsearch 8.15.2, and Microsoft SQL Server 2022) with native wire
// protocols, persistent state, HTTPS admin status, and telemetry emission.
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

	connSeq atomic.Uint32
}

// New creates a database, search, and cache device twin (default profile: postgres).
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
func (t *Twin) Vendor() string   { return "database" }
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

func (t *Twin) emitEvent(severity, protocol, message string, fields map[string]any) {
	t.mu.Lock()
	bus := t.telemetry
	t.mu.Unlock()
	if bus == nil {
		return
	}
	bus.Publish(core.TelemetryEvent{
		Source:   t.id,
		Category: "database",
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
	if st.Engine == "" {
		st.Engine = p.Engine
	}
	if st.Version == "" {
		st.Version = p.Version
	}
	if st.VersionBanner == "" {
		st.VersionBanner = p.VersionBanner
	}
	if st.Database == "" && p.DefaultDatabase != "" {
		st.Database = p.DefaultDatabase
	}
	if st.ClusterName == "" && p.DefaultCluster != "" {
		st.ClusterName = p.DefaultCluster
	}
	if st.ClusterUUID == "" {
		st.ClusterUUID = deterministicUUID("cluster", t.id, p.ID)
	}
	if st.Tables == nil {
		st.Tables = make(map[string]*SQLTable)
	}
	for name, tbl := range st.Tables {
		if tbl == nil {
			delete(st.Tables, name)
			continue
		}
		if tbl.Name == "" {
			tbl.Name = name
		}
		if tbl.Rows == nil {
			tbl.Rows = make([]map[string]string, 0)
		}
	}
	if st.Redis.Strings == nil {
		st.Redis.Strings = make(map[string]string)
	}
	if st.Redis.Hashes == nil {
		st.Redis.Hashes = make(map[string]map[string]string)
	}
	if st.Redis.Lists == nil {
		st.Redis.Lists = make(map[string][]string)
	}
	if st.Indices == nil {
		st.Indices = make(map[string]*ESIndex)
	}
	for name, idx := range st.Indices {
		if idx == nil {
			delete(st.Indices, name)
			continue
		}
		if idx.Name == "" {
			idx.Name = name
		}
		if idx.UUID == "" {
			idx.UUID = deterministicUUID("index", t.id, name)
		}
		if idx.Docs == nil {
			idx.Docs = make(map[string]ESDocument)
		}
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
		st.SNMP.SysContact = "dba@simverse.local"
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = "Data Center 1"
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

	ports := make([]core.CustomPort, 0, 5)
	if st.serviceEnabled("postgres") {
		ports = append(ports, core.CustomPort{Name: "postgres", Network: "tcp", Port: PortPostgres})
	}
	if st.serviceEnabled("mysql") {
		ports = append(ports, core.CustomPort{Name: "mysql", Network: "tcp", Port: PortMySQL})
	}
	if st.serviceEnabled("redis") {
		ports = append(ports, core.CustomPort{Name: "redis", Network: "tcp", Port: PortRedis})
	}
	if st.serviceEnabled("elasticsearch") {
		ports = append(ports, core.CustomPort{Name: "elasticsearch", Network: "http", Port: PortElasticsearch})
	}
	if st.serviceEnabled("mssql") {
		ports = append(ports, core.CustomPort{Name: "mssql", Network: "tcp", Port: PortMSSQL})
	}
	return ports
}

// HandleCustomTCP implements core.CustomTCPTwin for PostgreSQL, MySQL, Redis, and MSSQL.
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	switch port {
	case PortPostgres:
		return t.handlePostgresConn(ctx, conn)
	case PortMySQL:
		return t.handleMySQLConn(ctx, conn)
	case PortRedis:
		return t.handleRedisConn(ctx, conn)
	case PortMSSQL:
		return t.handleMSSQLConn(ctx, conn)
	default:
		if conn != nil {
			_ = conn.Close()
		}
		return fmt.Errorf("database twin %s: unsupported tcp port %d", t.id, port)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for Elasticsearch (:9200/http).
func (t *Twin) HandleCustomHTTP(port uint16, w http.ResponseWriter, r *http.Request) {
	if port == PortElasticsearch {
		t.handleElasticsearchHTTP(w, r)
		return
	}
	t.HandleHTTP(w, r)
}

// HandleSSH satisfies core.DeviceTwin; SSH is disabled on database device twins.
func (t *Twin) HandleSSH(_ context.Context, conn net.Conn) error {
	if conn != nil {
		_ = conn.Close()
	}
	return fmt.Errorf("ssh is not enabled on database device %s", t.id)
}

// HandleSNMP serves MIB-II system metadata via snmpserver.ServePDU when queried.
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
	return map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0":     {Type: gosnmp.OctetString, Value: st.SNMP.SysDescr},
		"1.3.6.1.2.1.1.2.0":     {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0":     {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0":     {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0":     {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0":     {Type: gosnmp.OctetString, Value: st.SNMP.SysLocation},
		"1.3.6.1.2.1.1.7.0":     {Type: gosnmp.Integer, Value: 72},
		"1.3.6.1.2.1.2.1.0":     {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.1": {Type: gosnmp.OctetString, Value: "eth0"},
		"1.3.6.1.2.1.2.2.1.7.1": {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1": {Type: gosnmp.Integer, Value: 1},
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
		return nil, fmt.Errorf("generate database cert key: %w", err)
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
			Organization: []string{st.effectiveProfile().VendorName},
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

// Reset restores baseline state and clears persisted records in the store.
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

// Seed hydrates the database twin with profile defaults and scenario-specific overrides.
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
	if cfg.Version != "" {
		st.Version = strings.TrimSpace(cfg.Version)
		if cfg.VersionBanner == "" {
			switch p.ID {
			case "postgres":
				st.VersionBanner = fmt.Sprintf("PostgreSQL %s on x86_64-pc-linux-gnu, compiled by gcc 12.2.0, 64-bit", st.Version)
			case "mysql":
				st.VersionBanner = st.Version
			default:
				st.VersionBanner = fmt.Sprintf("%s %s", p.Engine, st.Version)
			}
		}
	}
	if cfg.VersionBanner != "" {
		st.VersionBanner = strings.TrimSpace(cfg.VersionBanner)
	}
	if cfg.Database != "" {
		st.Database = strings.TrimSpace(cfg.Database)
		found := false
		for _, db := range st.Databases {
			if db == st.Database {
				found = true
				break
			}
		}
		if !found {
			st.Databases = append(st.Databases, st.Database)
		}
	}
	if cfg.ClusterName != "" {
		st.ClusterName = strings.TrimSpace(cfg.ClusterName)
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
	if len(cfg.Databases) > 0 {
		st.Databases = append([]string(nil), cfg.Databases...)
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

	// Merge seeded SQL tables.
	for name, tblCfg := range cfg.Tables {
		tblName := strings.ToLower(strings.TrimSpace(name))
		if tblName == "" {
			continue
		}
		schema := tblCfg.Schema
		if schema == "" {
			if p.ID == "mysql" {
				schema = st.Database
			} else if p.ID == "mssql" {
				schema = "dbo"
			} else {
				schema = "public"
			}
		}
		rows := make([]map[string]string, 0, len(tblCfg.Rows))
		for _, r := range tblCfg.Rows {
			row := make(map[string]string, len(r))
			for k, v := range r {
				if v == nil {
					continue
				}
				row[k] = fmt.Sprint(v)
			}
			rows = append(rows, row)
		}
		cols := append([]string(nil), tblCfg.Columns...)
		if len(cols) == 0 && len(rows) > 0 {
			for k := range rows[0] {
				cols = append(cols, k)
			}
		}
		st.Tables[tblName] = &SQLTable{
			Name:    tblName,
			Schema:  schema,
			Columns: cols,
			Rows:    rows,
		}
	}

	// Merge seeded Redis strings, hashes, and lists.
	for k, v := range cfg.RedisKeys {
		st.Redis.Strings[k] = fmt.Sprint(v)
	}
	for k, h := range cfg.RedisHashes {
		cp := make(map[string]string, len(h))
		for fk, fv := range h {
			cp[fk] = fv
		}
		st.Redis.Hashes[k] = cp
	}
	for k, l := range cfg.RedisLists {
		st.Redis.Lists[k] = append([]string(nil), l...)
	}

	// Merge seeded Elasticsearch indices & documents.
	now := time.Now().UTC().Format(time.RFC3339)
	for idxName, docs := range cfg.Indices {
		clean := strings.TrimSpace(idxName)
		if clean == "" {
			continue
		}
		idx := &ESIndex{
			Name:      clean,
			UUID:      deterministicUUID("index", t.id, clean),
			CreatedAt: now,
			Docs:      make(map[string]ESDocument, len(docs)),
		}
		for docID, rawDoc := range docs {
			src, ok := rawDoc.(map[string]any)
			if !ok {
				src = map[string]any{"value": rawDoc}
			}
			idx.Docs[docID] = ESDocument{
				ID:      docID,
				Version: 1,
				Source:  src,
			}
		}
		st.Indices[clean] = idx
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

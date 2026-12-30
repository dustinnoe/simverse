package storage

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
	_ core.CustomHTTPTwin        = (*Twin)(nil)
	_ core.TelemetryAware        = (*Twin)(nil)
	_ core.ServiceChangeNotifier = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
)

const (
	PortFTP      uint16 = 21
	PortDSMHTTP  uint16 = 5000
	PortDSMHTTPS uint16 = 5001
	PortS3HTTP   uint16 = 9000
	PortVeeamAPI uint16 = 9419
)

// Twin simulates enterprise storage, NAS, S3-compatible object storage, and backup/DR appliances
// (NetApp ONTAP 9.15, Synology DSM 7.2, MinIO S3, and Veeam Backup & Replication 12.2).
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
}

// New creates an enterprise storage device twin (default profile: netapp_ontap).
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
func (t *Twin) Vendor() string   { return "storage" }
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

func (t *Twin) ipString() string {
	if t.ip.IsValid() {
		return t.ip.Unmap().String()
	}
	return "127.0.0.1"
}

func (t *Twin) baselineState() DeviceState {
	return baselineStateForProfile(t.id, t.hostname, t.ipString(), ResolveProfile(DefaultProfileID))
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
	if st.Manufacturer == "" {
		st.Manufacturer = p.Manufacturer
	}
	if st.Model == "" {
		st.Model = p.Model
	}
	if st.DeviceType == "" {
		st.DeviceType = p.DeviceType
	}
	if st.SoftwareVersion == "" {
		st.SoftwareVersion = p.SoftwareVersion
	}
	if st.Serial == "" {
		st.Serial = deterministicSerial(t.id, p.ID)
	}
	if st.MACAddress == "" {
		st.MACAddress = deterministicMAC(t.id, p.ID)
	}
	if st.Location == "" {
		st.Location = p.DefaultLocation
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
		st.SNMP.SysContact = "storage-ops@simverse.local"
	}
	if st.SNMP.SysLocation == "" {
		st.SNMP.SysLocation = st.Location
	}
	if st.S3.Region == "" {
		st.S3.Region = "us-east-1"
	}
	if st.S3.AccessKey == "" {
		st.S3.AccessKey = "minioadmin"
	}
	if st.S3.SecretKey == "" {
		st.S3.SecretKey = "simverse"
	}
	if st.S3.Buckets == nil {
		st.S3.Buckets = make(map[string]*S3Bucket)
	}
	for _, b := range st.S3.Buckets {
		if b != nil && b.Objects == nil {
			b.Objects = make(map[string]*S3Object)
		}
	}
	if st.Synology.Sessions == nil {
		st.Synology.Sessions = make(map[string]string)
	}
	if st.Veeam.Tokens == nil {
		st.Veeam.Tokens = make(map[string]*VeeamToken)
	}
	return st
}

// ServiceEnabled implements core.PortPolicyTwin for standard Simverse listeners (https, ssh, snmp).
func (t *Twin) ServiceEnabled(proto string) bool {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https", "ssh", "snmp":
		return st.serviceEnabled(proto)
	default:
		return false
	}
}

// CustomPorts implements core.CustomPortsTwin, advertising profile-specific storage ports.
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 5)
	if st.serviceEnabled("ftp") {
		ports = append(ports, core.CustomPort{Name: "ftp", Network: "tcp", Port: PortFTP})
	}
	if st.serviceEnabled("dsm_http") {
		ports = append(ports, core.CustomPort{Name: "dsm_http", Network: "http", Port: PortDSMHTTP})
	}
	if st.serviceEnabled("dsm_https") {
		ports = append(ports, core.CustomPort{Name: "dsm_https", Network: "https", Port: PortDSMHTTPS})
	}
	if st.serviceEnabled("s3_http") {
		ports = append(ports, core.CustomPort{Name: "s3_http", Network: "http", Port: PortS3HTTP})
	}
	if st.serviceEnabled("veeam_api") {
		ports = append(ports, core.CustomPort{Name: "veeam_api", Network: "https", Port: PortVeeamAPI})
	}
	return ports
}

// HandleCustomTCP implements core.CustomTCPTwin for FTP (:21/tcp).
func (t *Twin) HandleCustomTCP(ctx context.Context, port uint16, conn net.Conn) error {
	switch port {
	case PortFTP:
		return t.handleFTPConn(ctx, conn)
	default:
		if conn != nil {
			_ = conn.Close()
		}
		return fmt.Errorf("storage twin %s: unsupported tcp port %d", t.id, port)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for profile-specific HTTP/HTTPS listeners.
func (t *Twin) HandleCustomHTTP(_ uint16, w http.ResponseWriter, r *http.Request) {
	t.HandleHTTP(w, r)
}

// HandleHTTP dispatches HTTP/HTTPS requests to the active storage profile API handler.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	profile := st.Profile
	t.mu.Unlock()

	switch profile {
	case "minio_s3":
		t.handleS3HTTP(w, r)
	case "synology_nas":
		t.handleSynologyHTTP(w, r)
	case "veeam_backup":
		t.handleVeeamHTTP(w, r)
	default:
		t.handleONTAPHTTP(w, r)
	}
}

// HandleSNMP serves MIB-II, ENTITY-MIB, and storage vendor OIDs via snmpserver.ServePDU.
func (t *Twin) HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	if !st.serviceEnabled("snmp") {
		return nil, nil
	}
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
		sysDescr = fmt.Sprintf("%s %s %s", st.Manufacturer, st.Model, st.SoftwareVersion)
	}
	sysLocation := st.SNMP.SysLocation
	if sysLocation == "" {
		sysLocation = st.Location
	}

	mib := map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0":            {Type: gosnmp.OctetString, Value: sysDescr},
		"1.3.6.1.2.1.1.2.0":            {Type: gosnmp.ObjectIdentifier, Value: sysObjID},
		"1.3.6.1.2.1.1.3.0":            {Type: gosnmp.TimeTicks, Value: uptimeTicks},
		"1.3.6.1.2.1.1.4.0":            {Type: gosnmp.OctetString, Value: st.SNMP.SysContact},
		"1.3.6.1.2.1.1.5.0":            {Type: gosnmp.OctetString, Value: st.Hostname},
		"1.3.6.1.2.1.1.6.0":            {Type: gosnmp.OctetString, Value: sysLocation},
		"1.3.6.1.2.1.1.7.0":            {Type: gosnmp.Integer, Value: 72},
		"1.3.6.1.2.1.2.1.0":            {Type: gosnmp.Integer, Value: 2},
		"1.3.6.1.2.1.2.2.1.2.1":        {Type: gosnmp.OctetString, Value: "e0M"},
		"1.3.6.1.2.1.2.2.1.7.1":        {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.1":        {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.2.2":        {Type: gosnmp.OctetString, Value: "e0a"},
		"1.3.6.1.2.1.2.2.1.7.2":        {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.2.2.1.8.2":        {Type: gosnmp.Integer, Value: 1},
		"1.3.6.1.2.1.47.1.1.1.1.2.1":   {Type: gosnmp.OctetString, Value: st.Model},
		"1.3.6.1.2.1.47.1.1.1.1.10.1":  {Type: gosnmp.OctetString, Value: st.SoftwareVersion},
		"1.3.6.1.2.1.47.1.1.1.1.11.1":  {Type: gosnmp.OctetString, Value: st.Serial},
	}

	switch st.Profile {
	case "netapp_ontap":
		mib["1.3.6.1.4.1.789.1.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.ONTAP.VersionFull}
		mib["1.3.6.1.4.1.789.1.1.5.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.789.1.1.9.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Serial}
		for i, vol := range st.ONTAP.Volumes {
			mib[fmt.Sprintf("1.3.6.1.4.1.789.1.5.4.1.2.%d", i+1)] = gosnmp.SnmpPDU{
				Type:  gosnmp.OctetString,
				Value: "/vol/" + vol.Name + "/",
			}
		}
	case "synology_nas":
		mib["1.3.6.1.2.1.2.2.1.2.1"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: "eth0"}
		mib["1.3.6.1.2.1.2.2.1.2.2"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: "eth1"}
		mib["1.3.6.1.4.1.6574.1.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: 1}
		mib["1.3.6.1.4.1.6574.1.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.Integer, Value: st.Synology.Temperature}
		mib["1.3.6.1.4.1.6574.1.5.1.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Model}
		mib["1.3.6.1.4.1.6574.1.5.2.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: st.Serial}
		mib["1.3.6.1.4.1.6574.1.5.3.0"] = gosnmp.SnmpPDU{Type: gosnmp.OctetString, Value: "DSM " + st.SoftwareVersion}
	}

	return mib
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
		return nil, fmt.Errorf("generate storage cert key: %w", err)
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
			Organization: []string{st.Manufacturer},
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

// Reset restores baseline state, clears persisted records, and triggers service re-sync.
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

// Seed hydrates the storage device twin with profile defaults and scenario-specific overrides.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	cfg, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(cfg.Profile)
	st := baselineStateForProfile(t.id, t.hostname, t.ipString(), p)

	if cfg.Hostname != "" {
		st.Hostname = strings.TrimSpace(cfg.Hostname)
		st.ONTAP.ClusterName = st.Hostname + "-cluster"
		st.ONTAP.NodeName = st.Hostname + "-01"
	}
	if cfg.Manufacturer != "" {
		st.Manufacturer = strings.TrimSpace(cfg.Manufacturer)
	}
	if cfg.Model != "" {
		st.Model = strings.TrimSpace(cfg.Model)
	}
	if cfg.SoftwareVersion != "" {
		st.SoftwareVersion = strings.TrimSpace(cfg.SoftwareVersion)
		st.Veeam.BuildVersion = st.SoftwareVersion
		st.ONTAP.VersionFull = fmt.Sprintf("NetApp Release %s: %s", st.SoftwareVersion, st.Model)
	}
	if cfg.Serial != "" {
		st.Serial = strings.TrimSpace(cfg.Serial)
	}
	if cfg.MACAddress != "" {
		st.MACAddress = strings.TrimSpace(cfg.MACAddress)
	}
	if cfg.Location != "" {
		st.Location = strings.TrimSpace(cfg.Location)
		st.SNMP.SysLocation = st.Location
	}
	if cfg.Username != nil {
		st.Username = *cfg.Username
	}
	if cfg.Password != nil {
		st.Password = *cfg.Password
	}
	if cfg.RequireAuth != nil {
		st.RequireAuth = boolPtr(*cfg.RequireAuth)
	} else if cfg.AuthRequired != nil {
		st.RequireAuth = boolPtr(*cfg.AuthRequired)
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
	if cfg.FTP != nil {
		st.FTP = *cfg.FTP
	}
	if cfg.Services != nil {
		st.Services = *cfg.Services
	}
	if cfg.TLS != nil {
		st.TLS = *cfg.TLS
	}

	// S3 overrides.
	if cfg.AccessKey != "" {
		st.S3.AccessKey = cfg.AccessKey
	}
	if cfg.SecretKey != "" {
		st.S3.SecretKey = cfg.SecretKey
	}
	if cfg.BearerToken != "" {
		st.S3.BearerToken = cfg.BearerToken
	}
	if cfg.Region != "" {
		st.S3.Region = cfg.Region
	}
	if len(cfg.Buckets) > 0 {
		nowStr := time.Now().UTC().Format(time.RFC3339)
		for bName, objs := range cfg.Buckets {
			b, ok := st.S3.Buckets[bName]
			if !ok || b == nil {
				b = &S3Bucket{
					Name:         bName,
					CreationDate: nowStr,
					Objects:      make(map[string]*S3Object),
				}
				st.S3.Buckets[bName] = b
			}
			for key, body := range objs {
				raw := []byte(body)
				b.Objects[key] = &S3Object{
					Key:          key,
					Data:         raw,
					ContentType:  detectContentType(key, raw),
					ETag:         md5Hex(raw),
					Size:         int64(len(raw)),
					LastModified: nowStr,
				}
			}
		}
	}

	// ONTAP overrides.
	if cfg.ClusterName != "" {
		st.ONTAP.ClusterName = strings.TrimSpace(cfg.ClusterName)
	}
	if len(cfg.Volumes) > 0 {
		nowStr := time.Now().UTC().Format(time.RFC3339)
		vols := make([]ONTAPVolume, len(cfg.Volumes))
		for i, v := range cfg.Volumes {
			if v.UUID == "" {
				v.UUID = deterministicUUID(t.id + ":seed-vol:" + v.Name)
			}
			if v.SVMName == "" && len(st.ONTAP.SVMs) > 0 {
				v.SVMName = st.ONTAP.SVMs[0].Name
				v.SVMUUID = st.ONTAP.SVMs[0].UUID
			}
			if v.Aggregate == "" {
				v.Aggregate = "aggr1_nvme"
			}
			if v.State == "" {
				v.State = "online"
			}
			if v.Style == "" {
				v.Style = "flexvol"
			}
			if v.SizeBytes == 0 {
				v.SizeBytes = 100 * 1024 * 1024 * 1024
			}
			if v.CreateTime == "" {
				v.CreateTime = nowStr
			}
			if v.SnapshotPolicy == "" {
				v.SnapshotPolicy = "default"
			}
			if v.ExportPolicy == "" {
				v.ExportPolicy = "default"
			}
			vols[i] = v
		}
		st.ONTAP.Volumes = vols
	}

	// Synology overrides.
	if len(cfg.Shares) > 0 {
		shares := make([]SynologyShare, len(cfg.Shares))
		for i, s := range cfg.Shares {
			if s.Path == "" {
				s.Path = "/" + strings.TrimPrefix(s.Name, "/")
			}
			if s.Volume == "" {
				s.Volume = "/volume1"
			}
			shares[i] = s
		}
		st.Synology.Shares = shares
	}

	// Veeam overrides.
	if len(cfg.Jobs) > 0 {
		st.Veeam.Jobs = append([]VeeamJob(nil), cfg.Jobs...)
	}
	if len(cfg.RestorePoints) > 0 {
		st.Veeam.RestorePoints = append([]VeeamRestorePoint(nil), cfg.RestorePoints...)
		recomputeVeeamRestoreCounts(&st.Veeam)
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

func recomputeVeeamRestoreCounts(v *VeeamState) {
	counts := make(map[string]int, len(v.Backups))
	for _, rp := range v.RestorePoints {
		counts[rp.BackupID]++
	}
	for i := range v.Backups {
		v.Backups[i].RestorePointsCount = counts[v.Backups[i].ID]
	}
}

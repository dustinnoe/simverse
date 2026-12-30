package compute

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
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
	_ core.ServiceChangeNotifier = (*Twin)(nil)
	_ core.TLSCertTwin           = (*Twin)(nil)
)

const (
	PortHTTP        uint16 = 80
	PortDockerHTTP  uint16 = 2375
	PortDockerHTTPS uint16 = 2376
	PortK8sAPI      uint16 = 6443
	PortPVEHTTPS    uint16 = 8006
	PortKubelet     uint16 = 10250
)

// Twin simulates virtualization, hypervisor, and container orchestration platforms
// across four built-in profiles: vmware_vcenter (default), proxmox_ve, kubernetes,
// and docker_host.
type Twin struct {
	id        string
	ip        netip.Addr
	hostname  string
	repo      *store.RecordRepository
	startedAt time.Time

	mu              sync.Mutex
	memState        *DeviceState
	telemetry       *core.TelemetryBus
	onServiceChange func()
	applianceCert   *tls.Certificate
}

// New creates a compute device twin (defaulting to profile "vmware_vcenter").
// When st is non-nil, mutable state is persisted under "device:<id>".
func New(id string, ip netip.Addr, hostname string, st *store.Store) *Twin {
	if hostname == "" {
		hostname = id + ".net.simverse"
	}
	var repo *store.RecordRepository
	if st != nil {
		repo = st.NewRepository("device:" + id)
	}
	t := &Twin{
		id:        id,
		ip:        ip,
		hostname:  hostname,
		repo:      repo,
		startedAt: time.Now().UTC(),
	}
	_ = t.ensureBaseline(context.Background())
	return t
}

func (t *Twin) ID() string       { return t.id }
func (t *Twin) Vendor() string   { return "compute" }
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

// ServiceEnabled implements core.PortPolicyTwin for standard Simverse listeners
// (https :443, ssh :22, snmp :161).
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

// CustomPorts implements core.CustomPortsTwin, advertising profile-appropriate
// HTTP and HTTPS control-plane listeners.
func (t *Twin) CustomPorts() []core.CustomPort {
	t.mu.Lock()
	st := t.loadStateLocked(context.Background())
	t.mu.Unlock()

	ports := make([]core.CustomPort, 0, 4)
	if st.serviceEnabled("http") {
		ports = append(ports, core.CustomPort{Name: "http", Network: "http", Port: PortHTTP})
	}
	if st.serviceEnabled("pve_https") {
		ports = append(ports, core.CustomPort{Name: "pve_https", Network: "https", Port: PortPVEHTTPS})
	}
	if st.serviceEnabled("k8s_api") {
		ports = append(ports, core.CustomPort{Name: "k8s_api", Network: "https", Port: PortK8sAPI})
	}
	if st.serviceEnabled("kubelet") {
		ports = append(ports, core.CustomPort{Name: "kubelet", Network: "https", Port: PortKubelet})
	}
	if st.serviceEnabled("docker_http") {
		ports = append(ports, core.CustomPort{Name: "docker_http", Network: "http", Port: PortDockerHTTP})
	}
	if st.serviceEnabled("docker_https") {
		ports = append(ports, core.CustomPort{Name: "docker_https", Network: "https", Port: PortDockerHTTPS})
	}
	return ports
}

// HandleHTTP serves requests received on standard HTTPS (:443), dispatching to
// the active profile's REST API surface.
func (t *Twin) HandleHTTP(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if r.URL.Path == "/status" && r.Method == http.MethodGet {
		t.handleStatus(w, st)
		return
	}

	switch st.effectiveProfile().ID {
	case "vmware_vcenter":
		t.handleVSphereHTTP(w, r)
	case "proxmox_ve":
		t.handleProxmoxHTTP(w, r)
	case "kubernetes":
		t.handleK8sAPIHTTP(w, r)
	case "docker_host":
		t.handleDockerHTTP(w, r)
	default:
		t.handleVSphereHTTP(w, r)
	}
}

// HandleCustomHTTP implements core.CustomHTTPTwin for profile-specific ports
// (:80, :2375, :2376, :6443, :8006, :10250).
func (t *Twin) HandleCustomHTTP(port uint16, w http.ResponseWriter, r *http.Request) {
	switch port {
	case PortKubelet:
		t.handleKubeletHTTP(w, r)
	case PortK8sAPI:
		t.handleK8sAPIHTTP(w, r)
	case PortPVEHTTPS:
		t.handleProxmoxHTTP(w, r)
	case PortDockerHTTP, PortDockerHTTPS:
		t.handleDockerHTTP(w, r)
	case PortHTTP:
		t.HandleHTTP(w, r)
	default:
		t.HandleHTTP(w, r)
	}
}

func (t *Twin) handleStatus(w http.ResponseWriter, st DeviceState) {
	p := st.effectiveProfile()
	writeJSON(w, http.StatusOK, map[string]any{
		"id":              t.id,
		"vendor":          t.Vendor(),
		"profile":         p.ID,
		"display_name":    p.DisplayName,
		"hostname":        st.Hostname,
		"ip":              t.ipString(),
		"product_version": st.ProductVersion,
		"build":           st.Build,
		"status":          "ok",
	})
}

// DeviceTLSConfig implements core.TLSCertTwin. When tls.appliance_cert is true,
// serves a profile-branded self-signed certificate; otherwise delegates to Simverse CA.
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
		return nil, fmt.Errorf("generate compute cert key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("generate compute cert serial: %w", err)
	}
	p := st.effectiveProfile()
	cn := t.hostname
	if cn == "" {
		cn = st.Hostname
	}
	now := time.Now().UTC()
	subject := pkix.Name{
		CommonName:   cn,
		Organization: []string{p.TLSOrg},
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
	if t.ip.IsValid() {
		if ip := net.ParseIP(t.ip.Unmap().String()); ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create compute appliance cert: %w", err)
	}
	t.applianceCert = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	return t.applianceCert, nil
}

func (t *Twin) ipString() string {
	if t.ip.IsValid() {
		return t.ip.Unmap().String()
	}
	return "127.0.0.1"
}

func (t *Twin) shortHostname() string {
	short := strings.SplitN(t.hostname, ".", 2)[0]
	if short == "" {
		return t.id
	}
	return short
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(ResolveProfile(DefaultProfileID))
}

func (t *Twin) baselineStateForProfile(p Profile) DeviceState {
	shortHost := t.shortHostname()
	now := time.Now().UTC()
	nowRFC := now.Format(time.RFC3339)
	nowUnix := now.Unix()

	accounts := []Account{
		{UserName: p.DefaultUser, Password: p.DefaultPassword, Role: "admin"},
	}
	if p.DefaultUser != "root" {
		accounts = append(accounts, Account{UserName: "root", Password: p.DefaultPassword, Role: "admin"})
	}

	st := DeviceState{
		Profile:        p.ID,
		Hostname:       shortHost,
		ProductVersion: p.ProductVersion,
		Build:          p.Build,
		Accounts:       accounts,
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SNMPSysDescr,
			SysObjectID: p.SNMPSysObjectID,
			SysLocation: "Simverse Data Center Rack 02",
			SysContact:  "infra-ops@simverse.local",
		},
		// Default vSphere / vCenter inventory
		VSphereSessions: []VSphereSession{},
		VSphereHosts: []VSphereHost{
			{
				Host:            "host-10",
				Name:            shortHost + "-esxi01.net.simverse",
				ConnectionState: "CONNECTED",
				PowerState:      "POWERED_ON",
			},
			{
				Host:            "host-11",
				Name:            shortHost + "-esxi02.net.simverse",
				ConnectionState: "CONNECTED",
				PowerState:      "POWERED_ON",
			},
		},
		VSphereDatastores: []VSphereDatastore{
			{
				Datastore: "datastore-10",
				Name:      "vsanDatastore",
				Type:      "VSAN",
				FreeSpace: 4398046511104, // 4 TiB
				Capacity:  8796093022208, // 8 TiB
			},
			{
				Datastore: "datastore-11",
				Name:      "nfs-iso-repo",
				Type:      "NFS",
				FreeSpace: 536870912000,  // 500 GiB
				Capacity:  1099511627776, // 1 TiB
			},
		},
		VSphereNetworks: []VSphereNetwork{
			{Network: "network-10", Name: "VM Network", Type: "STANDARD_PORTGROUP"},
			{Network: "dvportgroup-12", Name: "Prod-VLAN100", Type: "DISTRIBUTED_PORTGROUP"},
		},
		VSphereVMs: []VSphereVM{
			{
				VM:              "vm-101",
				Vmid:            101,
				Name:            "web-prod-01",
				PowerState:      "POWERED_ON",
				CPUCount:        4,
				MemorySizeMiB:   8192,
				GuestOS:         "UBUNTU_64",
				Host:            "host-10",
				Datastore:       "datastore-10",
				Network:         "dvportgroup-12",
				IPAddress:       "10.10.100.11",
				HardwareVersion: "VMX_21",
			},
			{
				VM:              "vm-102",
				Vmid:            102,
				Name:            "db-prod-01",
				PowerState:      "POWERED_ON",
				CPUCount:        8,
				MemorySizeMiB:   32768,
				GuestOS:         "RHEL_9_64",
				Host:            "host-10",
				Datastore:       "datastore-10",
				Network:         "dvportgroup-12",
				IPAddress:       "10.10.100.12",
				HardwareVersion: "VMX_21",
			},
			{
				VM:              "vm-103",
				Vmid:            103,
				Name:            "win-jump-01",
				PowerState:      "POWERED_OFF",
				CPUCount:        2,
				MemorySizeMiB:   4096,
				GuestOS:         "WINDOWS_2022_64",
				Host:            "host-11",
				Datastore:       "datastore-10",
				Network:         "network-10",
				IPAddress:       "10.10.100.20",
				HardwareVersion: "VMX_21",
			},
		},

		// Default Proxmox VE inventory
		ProxmoxTickets: []ProxmoxTicket{},
		ProxmoxNodes: []ProxmoxNode{
			{
				Node:    shortHost,
				Status:  "online",
				CPU:     0.18,
				MaxCPU:  16,
				Mem:     21474836480,  // 20 GiB
				MaxMem:  68719476736,  // 64 GiB
				Disk:    107374182400, // 100 GiB
				MaxDisk: 1099511627776,
				Uptime:  864000,
			},
		},
		ProxmoxStorages: []ProxmoxStorage{
			{
				Storage: "local",
				Node:    shortHost,
				Plugin:  "dir",
				Status:  "available",
				Disk:    42949672960,
				MaxDisk: 214748364800,
				Content: "iso,vztmpl,backup",
			},
			{
				Storage: "local-lvm",
				Node:    shortHost,
				Plugin:  "lvmthin",
				Status:  "available",
				Disk:    161061273600,
				MaxDisk: 858993459200,
				Content: "images,rootdir",
			},
		},
		ProxmoxVMs: []ProxmoxVM{
			{
				VMID:    100,
				Node:    shortHost,
				Name:    "app-vm-01",
				Status:  "running",
				CPUs:    4,
				CPU:     0.12,
				Mem:     4294967296,
				MaxMem:  8589934592,
				Disk:    21474836480,
				MaxDisk: 68719476736,
				Uptime:  432000,
				PID:     14210,
			},
			{
				VMID:    101,
				Node:    shortHost,
				Name:    "db-vm-01",
				Status:  "running",
				CPUs:    8,
				CPU:     0.24,
				Mem:     12884901888,
				MaxMem:  17179869184,
				Disk:    64424509440,
				MaxDisk: 137438953472,
				Uptime:  431500,
				PID:     14588,
			},
			{
				VMID:    102,
				Node:    shortHost,
				Name:    "staging-vm-01",
				Status:  "stopped",
				CPUs:    2,
				CPU:     0,
				Mem:     0,
				MaxMem:  4294967296,
				Disk:    10737418240,
				MaxDisk: 34359738368,
				Uptime:  0,
				PID:     0,
			},
		},

		// Default Kubernetes inventory
		K8sToken: DefaultK8sToken,
		K8sNamespaces: []K8sNamespace{
			{
				Metadata: K8sObjectMeta{Name: "default", UID: deterministicUUID(t.id, "ns-default"), CreationTimestamp: nowRFC},
				Phase:    "Active",
			},
			{
				Metadata: K8sObjectMeta{Name: "kube-system", UID: deterministicUUID(t.id, "ns-kube-system"), CreationTimestamp: nowRFC},
				Phase:    "Active",
			},
			{
				Metadata: K8sObjectMeta{Name: "production", UID: deterministicUUID(t.id, "ns-production"), CreationTimestamp: nowRFC},
				Phase:    "Active",
			},
		},
		K8sNodes: []K8sNode{
			{
				Metadata: K8sObjectMeta{
					Name:              shortHost,
					UID:               deterministicUUID(t.id, "node-cp"),
					Labels:            map[string]string{"kubernetes.io/hostname": shortHost, "node-role.kubernetes.io/control-plane": ""},
					CreationTimestamp: nowRFC,
				},
				Unschedulable:    false,
				InternalIP:       t.ipString(),
				KubeletVersion:   "v1.31.2",
				OSImage:          "Ubuntu 24.04.1 LTS",
				KernelVersion:    "6.8.0-45-generic",
				ContainerRuntime: "containerd://1.7.22",
				CPU:              "8",
				Memory:           "32Gi",
				Ready:            true,
			},
			{
				Metadata: K8sObjectMeta{
					Name:              shortHost + "-worker-01",
					UID:               deterministicUUID(t.id, "node-w1"),
					Labels:            map[string]string{"kubernetes.io/hostname": shortHost + "-worker-01", "node-role.kubernetes.io/worker": ""},
					CreationTimestamp: nowRFC,
				},
				Unschedulable:    false,
				InternalIP:       "10.240.0.21",
				KubeletVersion:   "v1.31.2",
				OSImage:          "Ubuntu 24.04.1 LTS",
				KernelVersion:    "6.8.0-45-generic",
				ContainerRuntime: "containerd://1.7.22",
				CPU:              "16",
				Memory:           "64Gi",
				Ready:            true,
			},
		},
		K8sPods: []K8sPod{
			{
				Metadata: K8sObjectMeta{
					Name:              "coredns-7c65d6cfc9-abc12",
					Namespace:         "kube-system",
					UID:               deterministicUUID(t.id, "pod-coredns"),
					Labels:            map[string]string{"k8s-app": "kube-dns"},
					CreationTimestamp: nowRFC,
				},
				NodeName:   shortHost,
				PodIP:      "10.244.0.2",
				Phase:      "Running",
				Containers: []K8sContainer{{Name: "coredns", Image: "registry.k8s.io/coredns/coredns:v1.11.3"}},
			},
			{
				Metadata: K8sObjectMeta{
					Name:              "api-gateway-6b8d9f7c4-xyz01",
					Namespace:         "default",
					UID:               deterministicUUID(t.id, "pod-apigw"),
					Labels:            map[string]string{"app": "api-gateway"},
					CreationTimestamp: nowRFC,
				},
				NodeName:   shortHost + "-worker-01",
				PodIP:      "10.244.1.10",
				Phase:      "Running",
				Containers: []K8sContainer{{Name: "api-gateway", Image: "nginx:1.27-alpine"}},
			},
		},
		K8sSecrets: []K8sSecret{
			{
				Metadata: K8sObjectMeta{
					Name:              "app-db-credentials",
					Namespace:         "default",
					UID:               deterministicUUID(t.id, "sec-db"),
					CreationTimestamp: nowRFC,
				},
				Type: "Opaque",
				Data: map[string]string{
					"username": base64.StdEncoding.EncodeToString([]byte("appuser")),
					"password": base64.StdEncoding.EncodeToString([]byte("simverse-db-secret")),
				},
			},
		},
		K8sServices: []K8sService{
			{
				Metadata: K8sObjectMeta{
					Name:              "kubernetes",
					Namespace:         "default",
					UID:               deterministicUUID(t.id, "svc-k8s"),
					CreationTimestamp: nowRFC,
				},
				Type:      "ClusterIP",
				ClusterIP: "10.96.0.1",
				Ports:     []K8sServicePort{{Name: "https", Protocol: "TCP", Port: 443, TargetPort: 6443}},
			},
			{
				Metadata: K8sObjectMeta{
					Name:              "api-gateway",
					Namespace:         "default",
					UID:               deterministicUUID(t.id, "svc-apigw"),
					Labels:            map[string]string{"app": "api-gateway"},
					CreationTimestamp: nowRFC,
				},
				Type:      "ClusterIP",
				ClusterIP: "10.96.10.25",
				Selector:  map[string]string{"app": "api-gateway"},
				Ports:     []K8sServicePort{{Name: "http", Protocol: "TCP", Port: 80, TargetPort: 8080}},
			},
		},
		K8sDeployments: []K8sDeployment{
			{
				Metadata: K8sObjectMeta{
					Name:              "api-gateway",
					Namespace:         "default",
					UID:               deterministicUUID(t.id, "dep-apigw"),
					Labels:            map[string]string{"app": "api-gateway"},
					CreationTimestamp: nowRFC,
				},
				Replicas:   2,
				Selector:   map[string]string{"app": "api-gateway"},
				Containers: []K8sContainer{{Name: "api-gateway", Image: "nginx:1.27-alpine"}},
			},
		},
		K8sNextPodOctet: 20,

		// Default Docker Engine inventory
		DockerEngineID: deterministicUUID(t.id, "docker-engine"),
		DockerImages: []DockerImage{
			{
				ID:       "sha256:" + deterministicDockerID(t.id, "img", "nginx:1.27-alpine"),
				RepoTags: []string{"nginx:1.27-alpine"},
				Created:  nowUnix - 86400*14,
				Size:     44120064,
			},
			{
				ID:       "sha256:" + deterministicDockerID(t.id, "img", "redis:7.4-alpine"),
				RepoTags: []string{"redis:7.4-alpine"},
				Created:  nowUnix - 86400*21,
				Size:     35840000,
			},
		},
		DockerContainers: []DockerContainer{
			{
				ID:        deterministicDockerID(t.id, "ctr", "web-proxy"),
				Name:      "web-proxy",
				Image:     "nginx:1.27-alpine",
				ImageID:   "sha256:" + deterministicDockerID(t.id, "img", "nginx:1.27-alpine"),
				Command:   "nginx -g 'daemon off;'",
				Cmd:       []string{"nginx", "-g", "daemon off;"},
				Created:   nowUnix - 86400*3,
				State:     "running",
				Status:    "Up 3 days",
				PID:       2101,
				IPAddress: "172.17.0.2",
				Ports:     []DockerPort{{IP: "0.0.0.0", PrivatePort: 80, PublicPort: 8080, Type: "tcp"}},
				StartedAt: now.Add(-72 * time.Hour).Format(time.RFC3339),
			},
			{
				ID:        deterministicDockerID(t.id, "ctr", "cache-redis"),
				Name:      "cache-redis",
				Image:     "redis:7.4-alpine",
				ImageID:   "sha256:" + deterministicDockerID(t.id, "img", "redis:7.4-alpine"),
				Command:   "redis-server",
				Cmd:       []string{"redis-server"},
				Created:   nowUnix - 86400*2,
				State:     "running",
				Status:    "Up 2 days",
				PID:       2145,
				IPAddress: "172.17.0.3",
				Ports:     []DockerPort{{IP: "0.0.0.0", PrivatePort: 6379, PublicPort: 6379, Type: "tcp"}},
				StartedAt: now.Add(-48 * time.Hour).Format(time.RFC3339),
			},
		},
		DockerNextSeq: 10,
	}

	return st
}

func (t *Twin) ensureBaseline(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.repo == nil {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		return nil
	}
	var st DeviceState
	if err := t.repo.Get(ctx, "state", "current", &st); errors.Is(err, store.ErrNotFound) {
		return t.repo.Put(ctx, "state", "current", t.baselineState())
	}
	return nil
}

func (t *Twin) loadStateLocked(ctx context.Context) DeviceState {
	var st DeviceState
	if t.repo == nil {
		if t.memState == nil {
			base := t.baselineState()
			t.memState = &base
		}
		st = cloneState(*t.memState)
	} else {
		if err := t.repo.Get(ctx, "state", "current", &st); err != nil {
			st = t.baselineState()
			_ = t.repo.Put(ctx, "state", "current", st)
		}
	}

	p := ResolveProfile(st.Profile)
	if st.Profile == "" {
		st.Profile = p.ID
	}
	if st.Hostname == "" {
		st.Hostname = t.shortHostname()
	}
	if st.ProductVersion == "" {
		st.ProductVersion = p.ProductVersion
	}
	if st.Build == "" {
		st.Build = p.Build
	}
	if st.SNMP.Community == "" {
		st.SNMP.Community = "public"
	}
	if st.SNMP.SysDescr == "" {
		st.SNMP.SysDescr = p.SNMPSysDescr
	}
	if st.SNMP.SysObjectID == "" {
		st.SNMP.SysObjectID = p.SNMPSysObjectID
	}
	if st.K8sToken == "" {
		st.K8sToken = DefaultK8sToken
	}
	if st.DockerEngineID == "" {
		st.DockerEngineID = deterministicUUID(t.id, "docker-engine")
	}
	return st
}

func (t *Twin) saveStateLocked(ctx context.Context, st DeviceState) error {
	if t.repo == nil {
		cp := cloneState(st)
		t.memState = &cp
		return nil
	}
	return t.repo.Put(ctx, "state", "current", st)
}

// Reset restores the compute twin to its default baseline state and clears persisted records.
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

// Seed applies scenario configuration to the compute twin and persists it.
func (t *Twin) Seed(ctx context.Context, data map[string]any) error {
	seed, err := decodeSeed(data)
	if err != nil {
		return err
	}

	p := ResolveProfile(seed.Profile)
	st := t.baselineStateForProfile(p)

	if seed.Hostname != "" {
		h := strings.TrimSpace(seed.Hostname)
		st.Hostname = h
		// Align default Proxmox node and primary K8s node name when not explicitly overridden.
		if len(seed.ProxmoxNodes) == 0 && len(st.ProxmoxNodes) > 0 {
			oldNode := st.ProxmoxNodes[0].Node
			st.ProxmoxNodes[0].Node = h
			for i := range st.ProxmoxVMs {
				if st.ProxmoxVMs[i].Node == oldNode {
					st.ProxmoxVMs[i].Node = h
				}
			}
			for i := range st.ProxmoxStorages {
				if st.ProxmoxStorages[i].Node == oldNode {
					st.ProxmoxStorages[i].Node = h
				}
			}
		}
		if len(seed.K8sNodes) == 0 && len(st.K8sNodes) > 0 {
			oldNode := st.K8sNodes[0].Metadata.Name
			st.K8sNodes[0].Metadata.Name = h
			if st.K8sNodes[0].Metadata.Labels != nil {
				st.K8sNodes[0].Metadata.Labels["kubernetes.io/hostname"] = h
			}
			for i := range st.K8sPods {
				if st.K8sPods[i].NodeName == oldNode {
					st.K8sPods[i].NodeName = h
				}
			}
		}
	}

	if seed.ProductVersion != "" {
		st.ProductVersion = strings.TrimSpace(seed.ProductVersion)
	} else if seed.Version != "" {
		st.ProductVersion = strings.TrimSpace(seed.Version)
	}
	if seed.Build != "" {
		st.Build = strings.TrimSpace(seed.Build)
	}
	if seed.Username != "" && len(st.Accounts) > 0 {
		st.Accounts[0].UserName = seed.Username
	}
	if seed.Password != "" {
		for i := range st.Accounts {
			st.Accounts[i].Password = seed.Password
		}
	}
	if len(seed.Accounts) > 0 {
		st.Accounts = append([]Account(nil), seed.Accounts...)
	}
	if seed.K8sToken != "" {
		st.K8sToken = seed.K8sToken
	} else if seed.Token != "" {
		st.K8sToken = seed.Token
	}
	if seed.KubeletAnonymousAuth != nil {
		st.KubeletAnonymousAuth = *seed.KubeletAnonymousAuth
	}
	if seed.ProxmoxAPIToken != "" {
		st.ProxmoxAPIToken = seed.ProxmoxAPIToken
	}

	if seed.Services != nil {
		st.Services = *seed.Services
	}
	if seed.Community != "" {
		st.SNMP.Community = seed.Community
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

	if len(seed.VSphereVMs) > 0 {
		st.VSphereVMs = normalizeVSphereVMs(seed.VSphereVMs)
	} else if len(seed.VMs) > 0 {
		st.VSphereVMs = normalizeVSphereVMs(seed.VMs)
	}
	if len(seed.VSphereHosts) > 0 {
		st.VSphereHosts = append([]VSphereHost(nil), seed.VSphereHosts...)
	}
	if len(seed.VSphereDatastores) > 0 {
		st.VSphereDatastores = append([]VSphereDatastore(nil), seed.VSphereDatastores...)
	}
	if len(seed.VSphereNetworks) > 0 {
		st.VSphereNetworks = append([]VSphereNetwork(nil), seed.VSphereNetworks...)
	}
	if len(seed.ProxmoxNodes) > 0 {
		st.ProxmoxNodes = append([]ProxmoxNode(nil), seed.ProxmoxNodes...)
	}
	if len(seed.ProxmoxVMs) > 0 {
		nodeName := st.Hostname
		if len(st.ProxmoxNodes) > 0 {
			nodeName = st.ProxmoxNodes[0].Node
		}
		vms := make([]ProxmoxVM, len(seed.ProxmoxVMs))
		for i, vm := range seed.ProxmoxVMs {
			if vm.Node == "" {
				vm.Node = nodeName
			}
			if vm.Status == "" {
				vm.Status = "running"
			}
			if vm.CPUs <= 0 {
				vm.CPUs = 2
			}
			if vm.MaxMem <= 0 {
				vm.MaxMem = 4294967296
			}
			vms[i] = vm
		}
		st.ProxmoxVMs = vms
	}
	if len(seed.K8sNamespaces) > 0 {
		st.K8sNamespaces = append([]K8sNamespace(nil), seed.K8sNamespaces...)
	}
	if len(seed.K8sNodes) > 0 {
		st.K8sNodes = append([]K8sNode(nil), seed.K8sNodes...)
	}
	if len(seed.K8sPods) > 0 {
		st.K8sPods = append([]K8sPod(nil), seed.K8sPods...)
	}
	if len(seed.K8sSecrets) > 0 {
		st.K8sSecrets = append([]K8sSecret(nil), seed.K8sSecrets...)
	}
	if len(seed.K8sServices) > 0 {
		st.K8sServices = append([]K8sService(nil), seed.K8sServices...)
	}
	if len(seed.K8sDeployments) > 0 {
		st.K8sDeployments = append([]K8sDeployment(nil), seed.K8sDeployments...)
	}
	if len(seed.DockerContainers) > 0 {
		st.DockerContainers = append([]DockerContainer(nil), seed.DockerContainers...)
	}
	if len(seed.DockerImages) > 0 {
		st.DockerImages = append([]DockerImage(nil), seed.DockerImages...)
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

func normalizeVSphereVMs(vms []VSphereVM) []VSphereVM {
	out := make([]VSphereVM, len(vms))
	for i, vm := range vms {
		if vm.VM == "" {
			vm.VM = fmt.Sprintf("vm-%d", 101+i)
		}
		if vm.Vmid == 0 {
			vm.Vmid = 101 + i
		}
		if vm.PowerState == "" {
			vm.PowerState = "POWERED_ON"
		}
		if vm.CPUCount <= 0 {
			vm.CPUCount = 2
		}
		if vm.MemorySizeMiB <= 0 {
			vm.MemorySizeMiB = 4096
		}
		if vm.GuestOS == "" {
			vm.GuestOS = "UBUNTU_64"
		}
		if vm.Host == "" {
			vm.Host = "host-10"
		}
		if vm.Datastore == "" {
			vm.Datastore = "datastore-10"
		}
		if vm.Network == "" {
			vm.Network = "network-10"
		}
		if vm.HardwareVersion == "" {
			vm.HardwareVersion = "VMX_21"
		}
		out[i] = vm
	}
	return out
}

func (t *Twin) emitTelemetry(category, severity, protocol, message string, fields map[string]any) {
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

func randomToken(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

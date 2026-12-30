package compute

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Account represents a local credential accepted by vSphere, Proxmox, or SSH.
type Account struct {
	UserName string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role,omitempty"`
}

// ServicesConfig allows per-listener overrides on top of the active profile defaults.
type ServicesConfig struct {
	HTTPS       *bool `json:"https,omitempty"`
	HTTP        *bool `json:"http,omitempty"`
	SSH         *bool `json:"ssh,omitempty"`
	SNMP        *bool `json:"snmp,omitempty"`
	PVEHTTPS    *bool `json:"pve_https,omitempty"`
	K8sAPI      *bool `json:"k8s_api,omitempty"`
	Kubelet     *bool `json:"kubelet,omitempty"`
	DockerHTTP  *bool `json:"docker_http,omitempty"`
	DockerHTTPS *bool `json:"docker_https,omitempty"`
}

// SNMPConfig configures SNMPv1/v2c community and MIB-II metadata.
type SNMPConfig struct {
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
}

// TLSConfig configures optional vendor self-signed appliance certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// --- VMware vSphere / vCenter state ---

type VSphereSession struct {
	ID               string `json:"id"`
	User             string `json:"user"`
	CreatedTime      string `json:"created_time"`
	LastAccessedTime string `json:"last_accessed_time"`
}

type VSphereVM struct {
	VM              string `json:"vm"`
	Vmid            int    `json:"vmid"`
	Name            string `json:"name"`
	PowerState      string `json:"power_state"` // POWERED_ON | POWERED_OFF | SUSPENDED
	CPUCount        int    `json:"cpu_count"`
	MemorySizeMiB   int    `json:"memory_size_MiB"`
	GuestOS         string `json:"guest_OS"`
	Host            string `json:"host"`
	Datastore       string `json:"datastore"`
	Network         string `json:"network"`
	IPAddress       string `json:"ip_address,omitempty"`
	HardwareVersion string `json:"hardware_version,omitempty"`
	ResetCount      int    `json:"reset_count,omitempty"`
}

type VSphereHost struct {
	Host            string `json:"host"`
	Name            string `json:"name"`
	ConnectionState string `json:"connection_state"` // CONNECTED | DISCONNECTED
	PowerState      string `json:"power_state"`      // POWERED_ON | POWERED_OFF | STANDBY
}

type VSphereDatastore struct {
	Datastore string `json:"datastore"`
	Name      string `json:"name"`
	Type      string `json:"type"` // VMFS | VSAN | NFS
	FreeSpace int64  `json:"free_space"`
	Capacity  int64  `json:"capacity"`
}

type VSphereNetwork struct {
	Network string `json:"network"`
	Name    string `json:"name"`
	Type    string `json:"type"` // STANDARD_PORTGROUP | DISTRIBUTED_PORTGROUP
}

// --- Proxmox VE state ---

type ProxmoxTicket struct {
	Ticket    string `json:"ticket"`
	CSRFToken string `json:"csrf_token"`
	Username  string `json:"username"`
	CreatedAt string `json:"created_at"`
}

type ProxmoxNode struct {
	Node    string  `json:"node"`
	Status  string  `json:"status"` // online | offline
	CPU     float64 `json:"cpu"`
	MaxCPU  int     `json:"maxcpu"`
	Mem     int64   `json:"mem"`
	MaxMem  int64   `json:"maxmem"`
	Disk    int64   `json:"disk"`
	MaxDisk int64   `json:"maxdisk"`
	Uptime  int64   `json:"uptime"`
}

type ProxmoxVM struct {
	VMID       int     `json:"vmid"`
	Node       string  `json:"node"`
	Name       string  `json:"name"`
	Status     string  `json:"status"` // running | stopped
	CPUs       int     `json:"cpus"`
	CPU        float64 `json:"cpu"`
	Mem        int64   `json:"mem"`
	MaxMem     int64   `json:"maxmem"`
	Disk       int64   `json:"disk"`
	MaxDisk    int64   `json:"maxdisk"`
	Uptime     int64   `json:"uptime"`
	PID        int     `json:"pid,omitempty"`
	ResetCount int     `json:"reset_count,omitempty"`
}

type ProxmoxStorage struct {
	Storage string `json:"storage"`
	Node    string `json:"node"`
	Plugin  string `json:"plugintype"`
	Status  string `json:"status"`
	Disk    int64  `json:"disk"`
	MaxDisk int64  `json:"maxdisk"`
	Content string `json:"content"`
}

// --- Kubernetes state ---

type K8sObjectMeta struct {
	Name              string            `json:"name"`
	Namespace         string            `json:"namespace,omitempty"`
	UID               string            `json:"uid,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	Annotations       map[string]string `json:"annotations,omitempty"`
	CreationTimestamp string            `json:"creationTimestamp,omitempty"`
}

type K8sNamespace struct {
	Metadata K8sObjectMeta `json:"metadata"`
	Phase    string        `json:"phase"` // Active
}

type K8sNode struct {
	Metadata        K8sObjectMeta `json:"metadata"`
	Unschedulable   bool          `json:"unschedulable"`
	InternalIP      string        `json:"internal_ip"`
	KubeletVersion  string        `json:"kubelet_version"`
	OSImage         string        `json:"os_image"`
	KernelVersion   string        `json:"kernel_version"`
	ContainerRuntime string       `json:"container_runtime"`
	CPU             string        `json:"cpu"`
	Memory          string        `json:"memory"`
	Ready           bool          `json:"ready"`
}

type K8sContainer struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type K8sPod struct {
	Metadata   K8sObjectMeta  `json:"metadata"`
	NodeName   string         `json:"nodeName"`
	PodIP      string         `json:"podIP"`
	Phase      string         `json:"phase"` // Running | Pending | Succeeded | Failed
	Containers []K8sContainer `json:"containers"`
}

type K8sSecret struct {
	Metadata K8sObjectMeta     `json:"metadata"`
	Type     string            `json:"type"`
	Data     map[string]string `json:"data"`
}

type K8sServicePort struct {
	Name       string `json:"name,omitempty"`
	Protocol   string `json:"protocol"`
	Port       int    `json:"port"`
	TargetPort int    `json:"targetPort"`
}

type K8sService struct {
	Metadata  K8sObjectMeta     `json:"metadata"`
	Type      string            `json:"type"` // ClusterIP | NodePort | LoadBalancer
	ClusterIP string            `json:"clusterIP"`
	Selector  map[string]string `json:"selector,omitempty"`
	Ports     []K8sServicePort  `json:"ports"`
}

type K8sDeployment struct {
	Metadata   K8sObjectMeta  `json:"metadata"`
	Replicas   int            `json:"replicas"`
	Selector   map[string]string `json:"selector,omitempty"`
	Containers []K8sContainer `json:"containers"`
}

// --- Docker Engine state ---

type DockerPort struct {
	IP          string `json:"IP,omitempty"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

type DockerContainer struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"` // without leading slash
	Image      string            `json:"image"`
	ImageID    string            `json:"image_id"`
	Command    string            `json:"command"`
	Cmd        []string          `json:"cmd,omitempty"`
	Env        []string          `json:"env,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
	Created    int64             `json:"created"`
	State      string            `json:"state"` // created | running | exited
	Status     string            `json:"status"`
	ExitCode   int               `json:"exit_code"`
	PID        int               `json:"pid"`
	IPAddress  string            `json:"ip_address"`
	Ports      []DockerPort      `json:"ports,omitempty"`
	StartedAt  string            `json:"started_at,omitempty"`
	FinishedAt string            `json:"finished_at,omitempty"`
}

type DockerImage struct {
	ID       string            `json:"id"`
	RepoTags []string          `json:"repo_tags"`
	Created  int64             `json:"created"`
	Size     int64             `json:"size"`
	Labels   map[string]string `json:"labels,omitempty"`
}

// DeviceState is the complete persisted state of a compute twin.
type DeviceState struct {
	Profile        string         `json:"profile"`
	Hostname       string         `json:"hostname"`
	ProductVersion string         `json:"product_version"`
	Build          string         `json:"build"`
	Accounts       []Account      `json:"accounts"`
	Services       ServicesConfig `json:"services"`
	SNMP           SNMPConfig     `json:"snmp"`
	TLS            TLSConfig      `json:"tls"`

	// VMware vSphere / vCenter state
	VSphereSessions   []VSphereSession   `json:"vsphere_sessions,omitempty"`
	VSphereVMs        []VSphereVM        `json:"vsphere_vms,omitempty"`
	VSphereHosts      []VSphereHost      `json:"vsphere_hosts,omitempty"`
	VSphereDatastores []VSphereDatastore `json:"vsphere_datastores,omitempty"`
	VSphereNetworks   []VSphereNetwork   `json:"vsphere_networks,omitempty"`

	// Proxmox VE state
	ProxmoxTickets  []ProxmoxTicket  `json:"proxmox_tickets,omitempty"`
	ProxmoxNodes    []ProxmoxNode    `json:"proxmox_nodes,omitempty"`
	ProxmoxVMs      []ProxmoxVM      `json:"proxmox_vms,omitempty"`
	ProxmoxStorages []ProxmoxStorage `json:"proxmox_storages,omitempty"`
	ProxmoxAPIToken string           `json:"proxmox_api_token,omitempty"`

	// Kubernetes state
	K8sToken               string          `json:"k8s_token,omitempty"`
	KubeletAnonymousAuth   bool            `json:"kubelet_anonymous_auth,omitempty"`
	K8sNamespaces          []K8sNamespace  `json:"k8s_namespaces,omitempty"`
	K8sNodes               []K8sNode       `json:"k8s_nodes,omitempty"`
	K8sPods                []K8sPod        `json:"k8s_pods,omitempty"`
	K8sSecrets             []K8sSecret     `json:"k8s_secrets,omitempty"`
	K8sServices            []K8sService    `json:"k8s_services,omitempty"`
	K8sDeployments         []K8sDeployment `json:"k8s_deployments,omitempty"`
	K8sNextPodOctet        int             `json:"k8s_next_pod_octet,omitempty"`

	// Docker Engine state
	DockerEngineID   string            `json:"docker_engine_id,omitempty"`
	DockerContainers []DockerContainer `json:"docker_containers,omitempty"`
	DockerImages     []DockerImage     `json:"docker_images,omitempty"`
	DockerNextSeq    int               `json:"docker_next_seq,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func (s DeviceState) effectiveProfile() Profile {
	return ResolveProfile(s.Profile)
}

func (s DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(s.SNMP.Community) != "" {
		return s.SNMP.Community
	}
	return "public"
}

func (s DeviceState) effectiveK8sToken() string {
	if strings.TrimSpace(s.K8sToken) != "" {
		return s.K8sToken
	}
	return DefaultK8sToken
}

func (s DeviceState) serviceEnabled(proto string) bool {
	p := s.effectiveProfile()
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		if s.Services.HTTPS != nil {
			return *s.Services.HTTPS
		}
		return p.DefaultHTTPS
	case "http":
		if s.Services.HTTP != nil {
			return *s.Services.HTTP
		}
		return p.DefaultHTTP
	case "ssh":
		if s.Services.SSH != nil {
			return *s.Services.SSH
		}
		return p.DefaultSSH
	case "snmp":
		if s.Services.SNMP != nil {
			return *s.Services.SNMP
		}
		return p.DefaultSNMP
	case "pve_https":
		if s.Services.PVEHTTPS != nil {
			return *s.Services.PVEHTTPS
		}
		return p.DefaultPVEHTTPS
	case "k8s_api":
		if s.Services.K8sAPI != nil {
			return *s.Services.K8sAPI
		}
		return p.DefaultK8sAPI
	case "kubelet":
		if s.Services.Kubelet != nil {
			return *s.Services.Kubelet
		}
		return p.DefaultKubelet
	case "docker_http":
		if s.Services.DockerHTTP != nil {
			return *s.Services.DockerHTTP
		}
		return p.DefaultDockerHTTP
	case "docker_https":
		if s.Services.DockerHTTPS != nil {
			return *s.Services.DockerHTTPS
		}
		return p.DefaultDockerHTTPS
	default:
		return false
	}
}

func (s DeviceState) authenticateAccount(username, password string) (Account, bool) {
	u := strings.TrimSpace(username)
	for _, acc := range s.Accounts {
		if acc.UserName == u && acc.Password == password {
			return acc, true
		}
	}
	return Account{}, false
}

// cloneState performs a deep copy of DeviceState slices/maps for nil-store isolation.
func cloneState(st DeviceState) DeviceState {
	raw, err := json.Marshal(st)
	if err != nil {
		return st
	}
	var cp DeviceState
	if err := json.Unmarshal(raw, &cp); err != nil {
		return st
	}
	return cp
}

type seedPayload struct {
	Profile              string          `json:"profile"`
	Hostname             string          `json:"hostname"`
	ProductVersion       string          `json:"product_version"`
	Version              string          `json:"version"`
	Build                string          `json:"build"`
	Username             string          `json:"username"`
	Password             string          `json:"password"`
	Accounts             []Account       `json:"accounts"`
	Community            string          `json:"community"`
	Token                string          `json:"token"`
	K8sToken             string          `json:"k8s_token"`
	KubeletAnonymousAuth *bool           `json:"kubelet_anonymous_auth"`
	ProxmoxAPIToken      string          `json:"proxmox_api_token"`
	Services             *ServicesConfig `json:"services"`
	SNMP                 *SNMPConfig     `json:"snmp"`
	TLS                  *TLSConfig      `json:"tls"`

	// Optional inventory overrides
	VMs               []VSphereVM       `json:"vms"`
	VSphereVMs        []VSphereVM       `json:"vsphere_vms"`
	VSphereHosts      []VSphereHost     `json:"vsphere_hosts"`
	VSphereDatastores []VSphereDatastore `json:"vsphere_datastores"`
	VSphereNetworks   []VSphereNetwork  `json:"vsphere_networks"`
	ProxmoxNodes      []ProxmoxNode     `json:"proxmox_nodes"`
	ProxmoxVMs        []ProxmoxVM       `json:"proxmox_vms"`
	K8sNamespaces     []K8sNamespace    `json:"k8s_namespaces"`
	K8sNodes          []K8sNode         `json:"k8s_nodes"`
	K8sPods           []K8sPod          `json:"k8s_pods"`
	K8sSecrets        []K8sSecret       `json:"k8s_secrets"`
	K8sServices       []K8sService      `json:"k8s_services"`
	K8sDeployments    []K8sDeployment   `json:"k8s_deployments"`
	DockerContainers  []DockerContainer `json:"docker_containers"`
	DockerImages      []DockerImage     `json:"docker_images"`
}

func decodeSeed(data map[string]any) (seedPayload, error) {
	var sp seedPayload
	if len(data) == 0 {
		return sp, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return sp, fmt.Errorf("encode compute seed: %w", err)
	}
	if err := json.Unmarshal(raw, &sp); err != nil {
		return sp, fmt.Errorf("decode compute seed: %w", err)
	}
	return sp, nil
}

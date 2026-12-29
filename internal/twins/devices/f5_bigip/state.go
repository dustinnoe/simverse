package f5_bigip

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Interface models a BIG-IP management or TMM switchport interface.
type Interface struct {
	Index       int    `json:"index" yaml:"index"`
	Name        string `json:"name" yaml:"name"`
	IPAddress   string `json:"ip_address" yaml:"ip_address"`
	MACAddress  string `json:"mac_address,omitempty" yaml:"mac_address,omitempty"`
	AdminUp     bool   `json:"admin_up" yaml:"admin_up"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// PoolMember models a backend server member inside an LTM load-balancing pool.
type PoolMember struct {
	Name    string `json:"name" yaml:"name"` // e.g., 10.10.20.11:443
	Address string `json:"address" yaml:"address"`
	Port    int    `json:"port" yaml:"port"`
	State   string `json:"state" yaml:"state"` // up | down | user-down
}

// Pool models an LTM load-balancing pool (/Common/<name>).
type Pool struct {
	Name      string       `json:"name" yaml:"name"`
	Partition string       `json:"partition,omitempty" yaml:"partition,omitempty"`
	LBMode    string       `json:"load_balancing_mode,omitempty" yaml:"load_balancing_mode,omitempty"`
	Monitor   string       `json:"monitor,omitempty" yaml:"monitor,omitempty"`
	Members   []PoolMember `json:"members,omitempty" yaml:"members,omitempty"`
}

// VirtualServer models an LTM virtual server (/Common/<name>).
type VirtualServer struct {
	Name        string   `json:"name" yaml:"name"`
	Partition   string   `json:"partition,omitempty" yaml:"partition,omitempty"`
	Destination string   `json:"destination" yaml:"destination"` // e.g., 10.10.100.10:443
	Pool        string   `json:"pool,omitempty" yaml:"pool,omitempty"`
	Profiles    []string `json:"profiles,omitempty" yaml:"profiles,omitempty"`
	Enabled     bool     `json:"enabled" yaml:"enabled"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
}

// SelfIP models a BIG-IP VLAN self IP address.
type SelfIP struct {
	Name         string `json:"name" yaml:"name"`
	Address      string `json:"address" yaml:"address"` // CIDR, e.g. 10.10.10.2/24
	VLAN         string `json:"vlan" yaml:"vlan"`
	TrafficGroup string `json:"traffic_group,omitempty" yaml:"traffic_group,omitempty"`
}

// ServiceConfig toggles exposed network protocols via core.PortPolicyTwin.
type ServiceConfig struct {
	HTTPS *bool `json:"https,omitempty" yaml:"https,omitempty"`
	HTTP  *bool `json:"http,omitempty" yaml:"http,omitempty"`
	SSH   *bool `json:"ssh,omitempty" yaml:"ssh,omitempty"`
	SNMP  *bool `json:"snmp,omitempty" yaml:"snmp,omitempty"`
}

// SSHConfig customizes SSH banner, default login shell (tmsh vs bash), and MOTD.
type SSHConfig struct {
	ServerVersion string `json:"server_version,omitempty" yaml:"server_version,omitempty"`
	DefaultShell  string `json:"default_shell,omitempty" yaml:"default_shell,omitempty"` // tmsh | bash
	Banner        string `json:"banner,omitempty" yaml:"banner,omitempty"`
}

// SNMPConfig customizes SNMPv1/v2c metadata.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Community   string `json:"community,omitempty" yaml:"community,omitempty"`
	SysLocation string `json:"sys_location,omitempty" yaml:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty" yaml:"sys_contact,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty" yaml:"sys_object_id,omitempty"`
}

// TLSConfig controls optional self-signed appliance TLS certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty" yaml:"appliance_cert,omitempty"`
}

// DeviceState holds persistent F5 BIG-IP / BIG-IQ state shared across SSH (tmsh/bash),
// HTTPS (TMUI + iControl REST), and SNMPv1/v2c.
type DeviceState struct {
	Profile        string            `json:"profile,omitempty"`
	Product        string            `json:"product"`
	Hostname       string            `json:"hostname"`
	Platform       string            `json:"platform"`
	MarketingName  string            `json:"marketing_name"`
	Version        string            `json:"version"`
	Build          string            `json:"build"`
	Edition        string            `json:"edition"`
	Hotfix         string            `json:"hotfix,omitempty"`
	ChassisSerial  string            `json:"chassis_serial"`
	BaseMAC        string            `json:"base_mac"`
	FailoverState  string            `json:"failover_state"`
	SyncStatus     string            `json:"sync_status"`
	Username       string            `json:"username"`
	Password       string            `json:"password"`
	Community      string            `json:"community"`
	Modules        map[string]string `json:"modules"`
	Pools          []Pool            `json:"pools"`
	VirtualServers []VirtualServer   `json:"virtual_servers"`
	SelfIPs        []SelfIP          `json:"self_ips"`
	Interfaces     []Interface       `json:"interfaces"`
	RPMPackages    []string          `json:"rpm_packages,omitempty"`
	AuthTokens     map[string]string `json:"auth_tokens,omitempty"`
	Services       ServiceConfig     `json:"services,omitempty"`
	SSH            SSHConfig         `json:"ssh,omitempty"`
	SNMP           SNMPConfig        `json:"snmp,omitempty"`
	TLS            TLSConfig         `json:"tls,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func (st DeviceState) effectiveProfile() DeviceProfile {
	return InferProfile(st.Profile, st.Product, st.MarketingName)
}

func (st DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(st.SNMP.Community) != "" {
		return st.SNMP.Community
	}
	if strings.TrimSpace(st.Community) != "" {
		return st.Community
	}
	return "public"
}

func (st DeviceState) effectiveShell() string {
	if strings.EqualFold(strings.TrimSpace(st.SSH.DefaultShell), "bash") {
		return "bash"
	}
	return "tmsh"
}

func (st DeviceState) serviceEnabled(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return true
	case "http":
		if st.Services.HTTP != nil {
			return *st.Services.HTTP
		}
		return true
	case "ssh":
		if st.Services.SSH != nil {
			return *st.Services.SSH
		}
		return true
	case "snmp":
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		return true
	default:
		return false
	}
}

func deterministicSerial(id, prefix string) string {
	if prefix == "" {
		prefix = "f5-ve"
	}
	sum := sha256.Sum256([]byte("simverse-f5-serial:" + id))
	h := hex.EncodeToString(sum[:])
	// F5 chassis serials follow f5-xxxx-xxxx style (e.g., f5-veab-12cd).
	return fmt.Sprintf("%s%s-%s", prefix, h[:2], h[2:6])
}

func deterministicMAC(id string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("simverse-f5-mac:%s:%d", id, index)))
	// F5 Networks OUI 00:01:d7
	return fmt.Sprintf("00:01:d7:%02x:%02x:%02x", sum[0], sum[1], byte((int(sum[2])+index)&0xff))
}

func defaultRPMPackages(product, version, build string) []string {
	base := strings.ToLower(strings.ReplaceAll(product, "-", ""))
	return []string{
		fmt.Sprintf("%s-tmos-%s-%s.x86_64", base, version, build),
		fmt.Sprintf("f5-rest-%s-%s.noarch", version, build),
		"openssl-1.0.2k-26.el7_9.x86_64",
		"openssh-server-7.4p1-23.el7_9.x86_64",
		"httpd-2.4.6-99.el7.f5.x86_64",
		"net-snmp-5.7.2-49.el7_9.x86_64",
	}
}

func (t *Twin) baselineStateForProfile(p DeviceProfile) DeviceState {
	shortHost := strings.SplitN(t.hostname, ".", 2)[0]
	if shortHost == "" {
		shortHost = t.id
	}

	ifaces := make([]Interface, len(p.DefaultInterfaces))
	for i, def := range p.DefaultInterfaces {
		iface := def
		if iface.Index == 0 {
			iface.Index = i + 1
		}
		if i == 0 && (iface.IPAddress == "" || iface.IPAddress == "unassigned") {
			iface.IPAddress = t.ip.Unmap().String()
		}
		if iface.IPAddress == "" {
			iface.IPAddress = "unassigned"
		}
		if iface.MACAddress == "" {
			iface.MACAddress = deterministicMAC(t.id, iface.Index)
		}
		ifaces[i] = iface
	}

	mods := make(map[string]string, len(p.DefaultModules))
	for k, v := range p.DefaultModules {
		mods[k] = v
	}

	pools := []Pool{
		{
			Name:      "web-app-pool",
			Partition: "Common",
			LBMode:    "least-connections-member",
			Monitor:   "/Common/https",
			Members: []PoolMember{
				{Name: "10.10.20.11:443", Address: "10.10.20.11", Port: 443, State: "up"},
				{Name: "10.10.20.12:443", Address: "10.10.20.12", Port: 443, State: "up"},
			},
		},
	}
	vservers := []VirtualServer{
		{
			Name:        "vs-web-https",
			Partition:   "Common",
			Destination: "/Common/10.10.100.10:443",
			Pool:        "/Common/web-app-pool",
			Profiles:    []string{"/Common/http", "/Common/tcp", "/Common/clientssl"},
			Enabled:     true,
			Description: "Corporate HTTPS Application VIP",
		},
	}
	selfIPs := []SelfIP{
		{Name: "self-external", Address: t.ip.Unmap().String() + "/16", VLAN: "/Common/external", TrafficGroup: "/Common/traffic-group-local-only"},
	}

	return DeviceState{
		Profile:        p.Name,
		Product:        p.Product,
		Hostname:       shortHost,
		Platform:       p.Platform,
		MarketingName:  p.MarketingName,
		Version:        p.DefaultVersion,
		Build:          p.DefaultBuild,
		Edition:        p.DefaultEdition,
		Hotfix:         p.DefaultHotfix,
		ChassisSerial:  deterministicSerial(t.id, p.SerialPrefix),
		BaseMAC:        deterministicMAC(t.id, 0),
		FailoverState:  "Active",
		SyncStatus:     "Standalone",
		Username:       "admin",
		Password:       "simverse",
		Community:      "public",
		Modules:        mods,
		Pools:          pools,
		VirtualServers: vservers,
		SelfIPs:        selfIPs,
		Interfaces:     ifaces,
		RPMPackages:    defaultRPMPackages(p.Product, p.DefaultVersion, p.DefaultBuild),
		AuthTokens:     map[string]string{},
		Services: ServiceConfig{
			HTTPS: boolPtr(true),
			HTTP:  boolPtr(true),
			SSH:   boolPtr(true),
			SNMP:  boolPtr(true),
		},
		SSH: SSHConfig{
			ServerVersion: p.SSHServerVersion,
			DefaultShell:  "tmsh",
		},
		SNMP: SNMPConfig{
			Enabled:     boolPtr(true),
			Community:   "public",
			SysLocation: "Simverse Lab Rack 2",
			SysContact:  "netops@simverse.local",
			SysObjectID: p.SysObjectID,
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(builtinProfiles[DefaultProfileName])
}

type seedPayload struct {
	Profile        string            `json:"profile"`
	Product        string            `json:"product"`
	Hostname       string            `json:"hostname"`
	Platform       string            `json:"platform"`
	Model          string            `json:"model"`
	MarketingName  string            `json:"marketing_name"`
	Version        string            `json:"version"`
	Build          string            `json:"build"`
	Edition        string            `json:"edition"`
	Hotfix         string            `json:"hotfix"`
	ChassisSerial  string            `json:"chassis_serial"`
	Serial         string            `json:"serial"`
	FailoverState  string            `json:"failover_state"`
	SyncStatus     string            `json:"sync_status"`
	Username       string            `json:"username"`
	Password       string            `json:"password"`
	Community      string            `json:"community"`
	Modules        map[string]string `json:"modules"`
	Pools          []Pool            `json:"pools"`
	VirtualServers []VirtualServer   `json:"virtual_servers"`
	SelfIPs        []SelfIP          `json:"self_ips"`
	Interfaces     []Interface       `json:"interfaces"`
	RPMPackages    []string          `json:"rpm_packages"`
	Services       *ServiceConfig    `json:"services"`
	SSH            *SSHConfig        `json:"ssh"`
	SNMP           *SNMPConfig       `json:"snmp"`
	TLS            *TLSConfig        `json:"tls"`
}

func decodeSeed(data map[string]any) (seedPayload, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return seedPayload{}, err
	}
	var seed seedPayload
	if err := json.Unmarshal(raw, &seed); err != nil {
		return seedPayload{}, fmt.Errorf("decode f5_bigip seed: %w", err)
	}
	return seed, nil
}

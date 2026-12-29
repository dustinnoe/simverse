package paloalto

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"strings"
)

// SecurityRule models a PAN-OS security policy rule.
type SecurityRule struct {
	Name        string `json:"name" yaml:"name"`
	From        string `json:"from" yaml:"from"`
	To          string `json:"to" yaml:"to"`
	Source      string `json:"source" yaml:"source"`
	Destination string `json:"destination" yaml:"destination"`
	Application string `json:"application" yaml:"application"`
	Service     string `json:"service" yaml:"service"`
	Action      string `json:"action" yaml:"action"` // allow | deny | drop
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// NetworkInterface models a PAN-OS data-plane or tunnel interface exposed via
// `show interface all`, SNMP MIB-II ifTable, and `/status`.
type NetworkInterface struct {
	ID         int    `json:"id,omitempty" yaml:"id,omitempty"`
	Name       string `json:"name" yaml:"name"`                               // e.g., "ethernet1/1", "tunnel.1"
	Zone       string `json:"zone,omitempty" yaml:"zone,omitempty"`           // e.g., "trust", "untrust"
	Vsys       int    `json:"vsys,omitempty" yaml:"vsys,omitempty"`           // defaults to 1
	Forwarding string `json:"forwarding,omitempty" yaml:"forwarding,omitempty"` // e.g., "vr:default"
	Tag        int    `json:"tag,omitempty" yaml:"tag,omitempty"`
	IPAddress  string `json:"ip_address,omitempty" yaml:"ip_address,omitempty"` // CIDR e.g. "10.10.1.1/24"
	MAC        string `json:"mac,omitempty" yaml:"mac,omitempty"`
	Speed      string `json:"speed,omitempty" yaml:"speed,omitempty"` // e.g., "1000/full/up"
	AdminUp    *bool  `json:"admin_up,omitempty" yaml:"admin_up,omitempty"`
}

func (n NetworkInterface) isUp() bool {
	if n.AdminUp != nil {
		return *n.AdminUp
	}
	return true
}

// IPsecTunnel models an IPsec site-to-site tunnel for `show network tunnel`.
type IPsecTunnel struct {
	Name            string `json:"name" yaml:"name"`
	IKEGateway      string `json:"ike_gateway" yaml:"ike_gateway"`
	TunnelInterface string `json:"tunnel_interface,omitempty" yaml:"tunnel_interface,omitempty"`
	CryptoProfile   string `json:"crypto_profile,omitempty" yaml:"crypto_profile,omitempty"`
	LocalSubnet     string `json:"local_subnet,omitempty" yaml:"local_subnet,omitempty"`
	RemoteSubnet    string `json:"remote_subnet,omitempty" yaml:"remote_subnet,omitempty"`
}

// IKEGateway models an IKE gateway for `show network ike gateway`.
type IKEGateway struct {
	Name          string `json:"name" yaml:"name"`
	PeerIP        string `json:"peer_ip" yaml:"peer_ip"`
	LocalIP       string `json:"local_ip,omitempty" yaml:"local_ip,omitempty"`
	Interface     string `json:"interface,omitempty" yaml:"interface,omitempty"`
	Version       string `json:"version,omitempty" yaml:"version,omitempty"` // ikev2 | ikev1
	CryptoProfile string `json:"crypto_profile,omitempty" yaml:"crypto_profile,omitempty"`
}

// GlobalProtectGateway models a GlobalProtect gateway for `show global-protect global-protect-gateway`.
type GlobalProtectGateway struct {
	Name             string `json:"name" yaml:"name"`
	AuthProfile      string `json:"auth_profile,omitempty" yaml:"auth_profile,omitempty"`
	TLSProfile       string `json:"tls_profile,omitempty" yaml:"tls_profile,omitempty"`
	TunnelMode       bool   `json:"tunnel_mode,omitempty" yaml:"tunnel_mode,omitempty"`
	IPPool           string `json:"ip_pool,omitempty" yaml:"ip_pool,omitempty"`
	SplitTunnelRoute string `json:"split_tunnel_route,omitempty" yaml:"split_tunnel_route,omitempty"`
}

// VPNConfig configures IPsec tunnels, IKE gateways, and GlobalProtect gateways
// reported by PAN-OS CLI configuration queries (including Nessus plugin 142491).
type VPNConfig struct {
	IPsecTunnels          []IPsecTunnel          `json:"ipsec_tunnels,omitempty" yaml:"ipsec_tunnels,omitempty"`
	IKEGateways           []IKEGateway           `json:"ike_gateways,omitempty" yaml:"ike_gateways,omitempty"`
	GlobalProtectGateways []GlobalProtectGateway `json:"globalprotect_gateways,omitempty" yaml:"globalprotect_gateways,omitempty"`
}

// ServicesConfig controls which network protocol listeners are active on the twin.
// Omitted (nil) fields default to true.
type ServicesConfig struct {
	SSH   *bool `json:"ssh,omitempty" yaml:"ssh,omitempty"`
	HTTPS *bool `json:"https,omitempty" yaml:"https,omitempty"`
	SNMP  *bool `json:"snmp,omitempty" yaml:"snmp,omitempty"`
}

// WebUIConfig controls PAN-OS management WebUI and XML API fingerprinting behaviors.
type WebUIConfig struct {
	// ServerHeader controls whether HTTP responses include `Server: PanWeb Server/ -`.
	// When nil, defaults to true for PAN-OS < 7.0 and false for PAN-OS >= 7.0.
	ServerHeader *bool `json:"server_header,omitempty" yaml:"server_header,omitempty"`
	// ExposePANHelp controls whether `/PAN_help/en/wwhelp/wwhimpl/common/private/title.js`
	// returns `<title>PAN_help</title>` (true) or redirects to `/php/logout.php` (false).
	// When nil, defaults to true for PAN-OS < 7.0 and false for PAN-OS >= 7.0.
	ExposePANHelp *bool `json:"expose_pan_help,omitempty" yaml:"expose_pan_help,omitempty"`
	// DefaultCredsWarning controls whether POST /php/login.php reports the PAN-OS default
	// admin credentials warning when logging in with valid credentials. When nil, defaults
	// to true only when username == "admin" and password == "admin".
	DefaultCredsWarning *bool `json:"default_creds_warning,omitempty" yaml:"default_creds_warning,omitempty"`
	// LegacyRestAPI controls whether `/esp/restapi.esp` serves XML API requests in addition
	// to `/api/`. When nil, defaults to true for PAN-OS < 9.0 and false for PAN-OS >= 9.0.
	LegacyRestAPI *bool `json:"legacy_rest_api,omitempty" yaml:"legacy_rest_api,omitempty"`
}

// SSHConfig controls SSH protocol banner and optional login disclaimer behavior.
type SSHConfig struct {
	ServerVersion   string `json:"server_version,omitempty" yaml:"server_version,omitempty"`
	LoginDisclaimer string `json:"login_disclaimer,omitempty" yaml:"login_disclaimer,omitempty"`
}

// SNMPConfig controls SNMPv1/v2c community authentication and MIB-II / PAN-COMMON-MIB identity.
type SNMPConfig struct {
	Community   string `json:"community,omitempty" yaml:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty" yaml:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty" yaml:"sys_object_id,omitempty"`
	SysLocation string `json:"sys_location,omitempty" yaml:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty" yaml:"sys_contact,omitempty"`
}

// TLSConfig controls TLS certificate presentation on the device's HTTPS listener.
type TLSConfig struct {
	// ApplianceCert, when true, presents a self-signed certificate with
	// O="Palo Alto Networks", OU="Support" (matching Nessus os_fingerprint_sslcert.nasl).
	// Defaults to false (uses Simverse Root CA leaf certs).
	ApplianceCert bool `json:"appliance_cert,omitempty" yaml:"appliance_cert,omitempty"`
}

// DeviceState persists full PAN-OS device identity, candidate/running config,
// interfaces, VPN settings, and protocol profiles in the unified store.
type DeviceState struct {
	Profile             string            `json:"profile"`
	Hostname            string            `json:"hostname"`
	Model               string            `json:"model"`
	Family              string            `json:"family"`
	Version             string            `json:"version"`
	Serial              string            `json:"serial"`
	MACAddress          string            `json:"mac_address"`
	Netmask             string            `json:"netmask"`
	DefaultGateway      string            `json:"default_gateway"`
	CloudMode           string            `json:"cloud_mode"`
	SystemMode          string            `json:"system_mode,omitempty"`
	OperationalMode     string            `json:"operational_mode"`
	MultiVsys           string            `json:"multi_vsys"`
	Uptime              string            `json:"uptime,omitempty"` // optional fixed override; live uptime when empty
	AppVersion          string            `json:"app_version"`
	AVVersion           string            `json:"av_version"`
	ThreatVersion       string            `json:"threat_version"`
	WildFireVersion     string            `json:"wildfire_version"`
	URLFilteringVersion string            `json:"url_filtering_version"`
	GPClientVersion     string            `json:"gp_client_version"`
	LogDBVersion        string            `json:"logdb_version"`
	Username            string            `json:"username"`
	Password            string            `json:"password"`
	APIKey              string            `json:"api_key"`
	RunningRules        []SecurityRule    `json:"running_rules"`
	CandidateRules      []SecurityRule    `json:"candidate_rules"`
	AddressObjects      map[string]string `json:"address_objects"`
	Interfaces          []NetworkInterface `json:"interfaces,omitempty"`
	VPN                 VPNConfig         `json:"vpn,omitempty"`
	Services            ServicesConfig    `json:"services,omitempty"`
	WebUI               WebUIConfig       `json:"webui,omitempty"`
	SSH                 SSHConfig         `json:"ssh,omitempty"`
	SNMP                SNMPConfig        `json:"snmp,omitempty"`
	TLS                 TLSConfig         `json:"tls,omitempty"`
	CommitCount         int               `json:"commit_count"`
}

func boolPtr(v bool) *bool { return &v }

func (st DeviceState) serviceEnabled(proto string) bool {
	switch proto {
	case "ssh":
		if st.Services.SSH != nil {
			return *st.Services.SSH
		}
		return true
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return true
	case "snmp":
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return true
	default:
		return false
	}
}

func (st DeviceState) sendPanWebServerHeader() bool {
	if st.WebUI.ServerHeader != nil {
		return *st.WebUI.ServerHeader
	}
	major := panosMajorVersion(st.Version)
	return major > 0 && major < 7
}

func (st DeviceState) exposePANHelp() bool {
	if st.WebUI.ExposePANHelp != nil {
		return *st.WebUI.ExposePANHelp
	}
	major := panosMajorVersion(st.Version)
	return major > 0 && major < 7
}

func (st DeviceState) allowLegacyRestAPI() bool {
	if st.WebUI.LegacyRestAPI != nil {
		return *st.WebUI.LegacyRestAPI
	}
	major := panosMajorVersion(st.Version)
	return major > 0 && major < 9
}

func (st DeviceState) showDefaultCredsWarning() bool {
	if st.WebUI.DefaultCredsWarning != nil {
		return *st.WebUI.DefaultCredsWarning
	}
	return st.Username == "admin" && st.Password == "admin"
}

func (st DeviceState) effectiveSSHServerVersion() string {
	if strings.TrimSpace(st.SSH.ServerVersion) != "" {
		return st.SSH.ServerVersion
	}
	return defaultSSHServerVersion(st.Version)
}

func deterministicPANSerial(id, model string) string {
	if strings.EqualFold(id, "fw01") && strings.EqualFold(model, "PA-3420") {
		return "024101009912"
	}
	sum := sha256.Sum256([]byte("simverse-panos-serial:" + id + ":" + model))
	// 12-digit Palo Alto numeric serial (e.g., 024101xxxxxx)
	var b strings.Builder
	b.WriteString("0241")
	for i := 0; i < 8; i++ {
		b.WriteByte('0' + (sum[i] % 10))
	}
	return b.String()
}

func deterministicPANMAC(seedKey string, offset byte) string {
	sum := sha256.Sum256([]byte("simverse-panos-mac:" + seedKey))
	// Palo Alto Networks IEEE OUI: 00:1b:17
	return fmt.Sprintf("00:1b:17:%02x:%02x:%02x", sum[0], sum[1], sum[2]+offset)
}

func defaultGatewayForIP(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.Is4() {
		return "10.10.0.254"
	}
	b := ip.As4()
	if b[3] == 1 {
		return fmt.Sprintf("%d.%d.%d.254", b[0], b[1], b[2])
	}
	return fmt.Sprintf("%d.%d.%d.1", b[0], b[1], b[2])
}

func defaultInterfacesForProfile(p DeviceProfile, id string, mgmtIP netip.Addr) []NetworkInterface {
	if p.DefaultPorts <= 0 {
		return nil
	}
	b := mgmtIP.Unmap().As4()
	if !mgmtIP.Unmap().Is4() {
		b = [4]byte{10, 10, 0, 1}
	}
	trustIP := fmt.Sprintf("10.10.1.%d/24", b[3])
	untrustIP := fmt.Sprintf("198.51.100.%d/24", b[3])
	return []NetworkInterface{
		{
			ID:         16,
			Name:       "ethernet1/1",
			Zone:       "trust",
			Vsys:       1,
			Forwarding: "vr:default",
			Tag:        0,
			IPAddress:  trustIP,
			MAC:        deterministicPANMAC(id+":eth1/1", 1),
			Speed:      "1000/full/up",
			AdminUp:    boolPtr(true),
		},
		{
			ID:         17,
			Name:       "ethernet1/2",
			Zone:       "untrust",
			Vsys:       1,
			Forwarding: "vr:default",
			Tag:        0,
			IPAddress:  untrustIP,
			MAC:        deterministicPANMAC(id+":eth1/2", 2),
			Speed:      "1000/full/up",
			AdminUp:    boolPtr(true),
		},
	}
}

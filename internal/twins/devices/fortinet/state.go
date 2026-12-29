package fortinet

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

// Interface models a Fortinet network interface exposed via CLI, REST API, and SNMP MIB-II.
type Interface struct {
	Index       int    `json:"index" yaml:"index"`
	Name        string `json:"name" yaml:"name"`
	Alias       string `json:"alias,omitempty" yaml:"alias,omitempty"`
	VDOM        string `json:"vdom,omitempty" yaml:"vdom,omitempty"`
	IPAddress   string `json:"ip_address" yaml:"ip_address"`
	SubnetMask  string `json:"subnet_mask" yaml:"subnet_mask"`
	Mode        string `json:"mode,omitempty" yaml:"mode,omitempty"` // static | dhcp
	AdminUp     bool   `json:"admin_up" yaml:"admin_up"`
	AllowAccess string `json:"allowaccess,omitempty" yaml:"allowaccess,omitempty"`
	Role        string `json:"role,omitempty" yaml:"role,omitempty"` // lan | wan | dmz | undefined
	MACAddress  string `json:"mac_address,omitempty" yaml:"mac_address,omitempty"`
}

// FirewallPolicy models a FortiOS IPv4 firewall policy entry.
type FirewallPolicy struct {
	ID       int    `json:"id" yaml:"id"`
	Name     string `json:"name" yaml:"name"`
	SrcIntf  string `json:"srcintf" yaml:"srcintf"`
	DstIntf  string `json:"dstintf" yaml:"dstintf"`
	SrcAddr  string `json:"srcaddr" yaml:"srcaddr"`
	DstAddr  string `json:"dstaddr" yaml:"dstaddr"`
	Action   string `json:"action" yaml:"action"` // accept | deny
	Service  string `json:"service" yaml:"service"`
	Schedule string `json:"schedule,omitempty" yaml:"schedule,omitempty"`
	NAT      bool   `json:"nat,omitempty" yaml:"nat,omitempty"`
	Status   string `json:"status,omitempty" yaml:"status,omitempty"` // enable | disable
	Comments string `json:"comments,omitempty" yaml:"comments,omitempty"`
}

// StaticRoute models a FortiOS static route entry.
type StaticRoute struct {
	SeqNum  int    `json:"seq_num" yaml:"seq_num"`
	Dst     string `json:"dst" yaml:"dst"`         // e.g., "0.0.0.0 0.0.0.0"
	Gateway string `json:"gateway" yaml:"gateway"` // e.g., "10.10.1.1"
	Device  string `json:"device" yaml:"device"`   // e.g., "wan1"
	Status  string `json:"status,omitempty" yaml:"status,omitempty"`
}

// SSLVPNConfig controls FortiGate SSL VPN web portal and settings.
type SSLVPNConfig struct {
	Enabled       *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Port          int    `json:"port,omitempty" yaml:"port,omitempty"`
	SourceIntf    string `json:"source_interface,omitempty" yaml:"source_interface,omitempty"`
	DefaultPortal string `json:"default_portal,omitempty" yaml:"default_portal,omitempty"`
	Realm         string `json:"realm,omitempty" yaml:"realm,omitempty"`
}

// ServicesConfig controls which protocol listeners are active on the twin.
type ServicesConfig struct {
	SSH   *bool `json:"ssh,omitempty" yaml:"ssh,omitempty"`
	HTTPS *bool `json:"https,omitempty" yaml:"https,omitempty"`
	HTTP  *bool `json:"http,omitempty" yaml:"http,omitempty"`
	SNMP  *bool `json:"snmp,omitempty" yaml:"snmp,omitempty"`
}

// SSHConfig controls SSH banner and optional FortiOS post-login disclaimer prompt.
type SSHConfig struct {
	ServerVersion   string `json:"server_version,omitempty" yaml:"server_version,omitempty"`
	LoginDisclaimer string `json:"login_disclaimer,omitempty" yaml:"login_disclaimer,omitempty"`
}

// SNMPConfig controls SNMPv1/v2c community and Fortinet MIB metadata.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Community   string `json:"community,omitempty" yaml:"community,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty" yaml:"sys_object_id,omitempty"`
	SysLocation string `json:"sys_location,omitempty" yaml:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty" yaml:"sys_contact,omitempty"`
}

// TLSConfig controls appliance certificate behavior.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty" yaml:"appliance_cert,omitempty"`
}

// DeviceState is persisted in SQLite and shared across SSH, HTTPS/REST, and SNMP.
type DeviceState struct {
	Profile          string            `json:"profile"`
	ProductFamily    string            `json:"product_family"`
	Model            string            `json:"model"`
	PlatformType     string            `json:"platform_type"`
	Version          string            `json:"version"`
	Build            string            `json:"build"`
	ReleaseDate      string            `json:"release_date"`
	ReleaseTag       string            `json:"release_tag"`
	Hostname         string            `json:"hostname"`
	Serial           string            `json:"serial"`
	PartNumber       string            `json:"part_number"`
	VDOM             string            `json:"vdom"`
	HAMode           string            `json:"ha_mode"`
	Username         string            `json:"username"`
	Password         string            `json:"password"`
	Community        string            `json:"community"`
	APITokens        map[string]string `json:"api_tokens,omitempty"`
	Interfaces       []Interface       `json:"interfaces"`
	FirewallPolicies []FirewallPolicy  `json:"firewall_policies"`
	StaticRoutes     []StaticRoute     `json:"static_routes"`
	SSLVPN           SSLVPNConfig      `json:"ssl_vpn"`
	Services         ServicesConfig    `json:"services"`
	SSH              SSHConfig         `json:"ssh"`
	SNMP             SNMPConfig        `json:"snmp"`
	TLS              TLSConfig         `json:"tls"`
}

func (s DeviceState) effectiveProfile() DeviceProfile {
	return InferProfile(s.Profile, s.ProductFamily, s.Model)
}

func (s DeviceState) effectiveFamily() string {
	if f := NormalizeFamily(s.ProductFamily); f != "" {
		return f
	}
	return s.effectiveProfile().ProductFamily
}

func (s DeviceState) effectiveVersion() string {
	if strings.TrimSpace(s.Version) != "" {
		return strings.TrimPrefix(strings.TrimSpace(s.Version), "v")
	}
	return s.effectiveProfile().DefaultVersion
}

func (s DeviceState) effectiveBuild() string {
	if strings.TrimSpace(s.Build) != "" {
		return strings.TrimSpace(s.Build)
	}
	return s.effectiveProfile().DefaultBuild
}

func (s DeviceState) effectiveDate() string {
	if strings.TrimSpace(s.ReleaseDate) != "" {
		return strings.TrimSpace(s.ReleaseDate)
	}
	return s.effectiveProfile().DefaultDate
}

func (s DeviceState) effectiveTag() string {
	if strings.TrimSpace(s.ReleaseTag) != "" {
		return strings.TrimSpace(s.ReleaseTag)
	}
	return s.effectiveProfile().ReleaseTag
}

func (s DeviceState) effectiveSSHVersion() string {
	if strings.TrimSpace(s.SSH.ServerVersion) != "" {
		return strings.TrimSpace(s.SSH.ServerVersion)
	}
	return s.effectiveProfile().SSHServerVersion
}

func (s DeviceState) effectiveCommunity() string {
	if s.SNMP.Community != "" {
		return s.SNMP.Community
	}
	if s.Community != "" {
		return s.Community
	}
	return "public"
}

func (s DeviceState) sslVPNEnabled() bool {
	if s.SSLVPN.Enabled != nil {
		return *s.SSLVPN.Enabled
	}
	return s.effectiveProfile().DefaultSSLVPN
}

// versionBannerLine renders the canonical Fortinet firmware string used in
// `get system status`, SNMP `fgSysVersion`, and SNMP `sysDescr`.
func (s DeviceState) versionBannerLine() string {
	return fmt.Sprintf("v%s,build%s,%s (%s)", s.effectiveVersion(), s.effectiveBuild(), s.effectiveDate(), s.effectiveTag())
}

// fullModelVersionString returns "<Model> v<Version>,build<Build>,<Date> (<Tag>)".
func (s DeviceState) fullModelVersionString() string {
	return fmt.Sprintf("%s %s", s.Model, s.versionBannerLine())
}

func boolPtr(b bool) *bool { return &b }

func deterministicSerial(id, prefix string) string {
	sum := sha256.Sum256([]byte("simverse-fortinet-serial:" + id))
	const alpha = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	if prefix == "" {
		prefix = "FG100F"
	}
	// Standard 16-character Fortinet serial format (e.g. FG100FTK24001234)
	suffix := make([]byte, 10)
	suffix[0] = 'T'
	suffix[1] = 'K'
	for i := 2; i < 10; i++ {
		suffix[i] = alpha[int(sum[i])%10] // numeric tail
	}
	return prefix + string(suffix)
}

func deterministicMAC(id string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("simverse-fortinet-mac:%s:%d", id, index)))
	// Fortinet OUI 00:09:0f
	return fmt.Sprintf("00:09:0f:%02x:%02x:%02x", sum[0], sum[1], byte((int(sum[2])+index)&0xff))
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
		if iface.VDOM == "" {
			iface.VDOM = "root"
		}
		if i == 0 && iface.IPAddress == "" {
			iface.IPAddress = t.ip.Unmap().String()
			if iface.SubnetMask == "" {
				iface.SubnetMask = "255.255.0.0"
			}
		}
		if iface.IPAddress == "" {
			iface.IPAddress = "0.0.0.0"
		}
		if iface.SubnetMask == "" {
			if iface.IPAddress == "0.0.0.0" {
				iface.SubnetMask = "0.0.0.0"
			} else {
				iface.SubnetMask = "255.255.255.0"
			}
		}
		if iface.MACAddress == "" {
			iface.MACAddress = deterministicMAC(t.id, iface.Index)
		}
		ifaces[i] = iface
	}

	var policies []FirewallPolicy
	var routes []StaticRoute
	if p.ProductFamily == FamilyFortiGate {
		policies = []FirewallPolicy{
			{
				ID:       1,
				Name:     "Allow-Corporate-Outbound",
				SrcIntf:  "port1",
				DstIntf:  "wan1",
				SrcAddr:  "all",
				DstAddr:  "all",
				Action:   "accept",
				Service:  "HTTP HTTPS DNS",
				Schedule: "always",
				NAT:      true,
				Status:   "enable",
				Comments: "Baseline outbound internet access",
			},
			{
				ID:       2,
				Name:     "Deny-Untrusted-Inbound",
				SrcIntf:  "wan1",
				DstIntf:  "port1",
				SrcAddr:  "all",
				DstAddr:  "all",
				Action:   "deny",
				Service:  "ALL",
				Schedule: "always",
				NAT:      false,
				Status:   "enable",
				Comments: "Explicit inbound deny",
			},
		}
		gwDev := "wan1"
		if len(ifaces) > 0 {
			gwDev = ifaces[0].Name
		}
		routes = []StaticRoute{
			{SeqNum: 1, Dst: "0.0.0.0 0.0.0.0", Gateway: "10.10.1.1", Device: gwDev, Status: "enable"},
		}
	}

	return DeviceState{
		Profile:          p.Name,
		ProductFamily:    p.ProductFamily,
		Model:            p.Model,
		PlatformType:     p.PlatformType,
		Version:          p.DefaultVersion,
		Build:            p.DefaultBuild,
		ReleaseDate:      p.DefaultDate,
		ReleaseTag:       p.ReleaseTag,
		Hostname:         shortHost,
		Serial:           deterministicSerial(t.id, p.SerialPrefix),
		PartNumber:       p.PartNumber,
		VDOM:             "root",
		HAMode:           "standalone",
		Username:         "admin",
		Password:         "simverse",
		Community:        "public",
		APITokens:        map[string]string{"simverse-forti-api-token": "admin"},
		Interfaces:       ifaces,
		FirewallPolicies: policies,
		StaticRoutes:     routes,
		SSLVPN: SSLVPNConfig{
			Enabled:       boolPtr(p.DefaultSSLVPN),
			Port:          443,
			SourceIntf:    "wan1",
			DefaultPortal: "full-access",
		},
		Services: ServicesConfig{
			SSH:   boolPtr(true),
			HTTPS: boolPtr(true),
			HTTP:  boolPtr(false),
			SNMP:  boolPtr(true),
		},
		SSH: SSHConfig{
			ServerVersion: p.SSHServerVersion,
		},
		SNMP: SNMPConfig{
			Enabled:     boolPtr(true),
			Community:   "public",
			SysObjectID: p.SysObjectID,
			SysLocation: "Simverse Lab DC1",
			SysContact:  "netops@simverse.local",
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(builtinProfiles["fg-100f"])
}

type seedConfig struct {
	Profile          string           `json:"profile"`
	ProductFamily    string           `json:"product_family"`
	Model            string           `json:"model"`
	Version          string           `json:"version"`
	Build            string           `json:"build"`
	ReleaseDate      string           `json:"release_date"`
	ReleaseTag       string           `json:"release_tag"`
	Hostname         string           `json:"hostname"`
	Serial           string           `json:"serial"`
	VDOM             string           `json:"vdom"`
	HAMode           string           `json:"ha_mode"`
	Username         string           `json:"username"`
	Password         string           `json:"password"`
	Community        string           `json:"community"`
	Interfaces       []Interface      `json:"interfaces"`
	FirewallPolicies []FirewallPolicy `json:"firewall_policies"`
	StaticRoutes     []StaticRoute    `json:"static_routes"`
	SSLVPN           *SSLVPNConfig    `json:"ssl_vpn"`
	Services         *ServicesConfig  `json:"services"`
	SSH              *SSHConfig       `json:"ssh"`
	SNMP             *SNMPConfig      `json:"snmp"`
	TLS              *TLSConfig       `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return seedConfig{}, err
	}
	var sc seedConfig
	if err := json.Unmarshal(raw, &sc); err != nil {
		return seedConfig{}, err
	}
	return sc, nil
}

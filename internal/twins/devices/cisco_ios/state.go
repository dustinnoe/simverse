package cisco_ios

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// Interface models a Cisco switch, router, or appliance interface.
type Interface struct {
	Index       int    `json:"index" yaml:"index"`
	Name        string `json:"name" yaml:"name"`
	IPAddress   string `json:"ip_address" yaml:"ip_address"`
	SubnetMask  string `json:"subnet_mask,omitempty" yaml:"subnet_mask,omitempty"`
	MACAddress  string `json:"mac_address,omitempty" yaml:"mac_address,omitempty"`
	AdminUp     bool   `json:"admin_up" yaml:"admin_up"`
	Description string `json:"description,omitempty" yaml:"description,omitempty"`
}

// ServiceConfig controls which network services the Cisco twin exposes via core.PortPolicyTwin.
type ServiceConfig struct {
	HTTPS *bool `json:"https,omitempty" yaml:"https,omitempty"`
	HTTP  *bool `json:"http,omitempty" yaml:"http,omitempty"`
	SSH   *bool `json:"ssh,omitempty" yaml:"ssh,omitempty"`
	SNMP  *bool `json:"snmp,omitempty" yaml:"snmp,omitempty"`
}

// SSHConfig customizes SSH identification, userauth banner, and post-login banner.
type SSHConfig struct {
	ServerVersion  string `json:"server_version,omitempty" yaml:"server_version,omitempty"`
	UserAuthBanner string `json:"userauth_banner,omitempty" yaml:"userauth_banner,omitempty"`
	Banner         string `json:"banner,omitempty" yaml:"banner,omitempty"`
}

// SNMPConfig customizes SNMPv1/v2c metadata.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Community   string `json:"community,omitempty" yaml:"community,omitempty"`
	SysLocation string `json:"sys_location,omitempty" yaml:"sys_location,omitempty"`
	SysContact  string `json:"sys_contact,omitempty" yaml:"sys_contact,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty" yaml:"sys_object_id,omitempty"`
}

// WebUIConfig toggles Cisco HTTPS management surfaces (ASA SSL VPN, ISE WebUI).
type WebUIConfig struct {
	ASASSLVPN *bool `json:"asa_ssl_vpn,omitempty" yaml:"asa_ssl_vpn,omitempty"`
	ISEWebUI  *bool `json:"ise_webui,omitempty" yaml:"ise_webui,omitempty"`
}

// TLSConfig controls per-twin TLS certificate presentation via core.TLSCertTwin.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty" yaml:"appliance_cert,omitempty"`
}

// DeviceState holds persistent Cisco appliance configuration, identity, and interface status.
type DeviceState struct {
	Profile        string        `json:"profile,omitempty"`
	OSFamily       string        `json:"os_family,omitempty"`
	Hostname       string        `json:"hostname"`
	Model          string        `json:"model"`
	IOSVersion     string        `json:"ios_version"`
	Version        string        `json:"version,omitempty"`
	Build          string        `json:"build,omitempty"`
	Image          string        `json:"image,omitempty"`
	Serial         string        `json:"serial,omitempty"`
	Patches        []string      `json:"patches,omitempty"`
	OperatingMode  string        `json:"operating_mode,omitempty"`
	AsyncOSProduct string        `json:"asyncos_product,omitempty"`
	ViptelaType    string        `json:"viptela_type,omitempty"`
	Username       string        `json:"username"`
	Password       string        `json:"password"`
	Community      string        `json:"community"`
	Interfaces     []Interface   `json:"interfaces"`
	ACLs           []string      `json:"acls"`
	Services       ServiceConfig `json:"services,omitempty"`
	SSH            SSHConfig     `json:"ssh,omitempty"`
	SNMP           SNMPConfig    `json:"snmp,omitempty"`
	WebUI          WebUIConfig   `json:"webui,omitempty"`
	TLS            TLSConfig     `json:"tls,omitempty"`
}

func boolPtr(v bool) *bool { return &v }

func (st DeviceState) effectiveVersion() string {
	if strings.TrimSpace(st.Version) != "" {
		return strings.TrimSpace(st.Version)
	}
	return strings.TrimSpace(st.IOSVersion)
}

func (st DeviceState) effectiveOSFamily() string {
	if fam := NormalizeOSFamily(st.OSFamily); fam != "" {
		return fam
	}
	return InferProfile(st.Profile, st.OSFamily, st.Model).OSFamily
}

func (st DeviceState) effectiveProfile() DeviceProfile {
	return InferProfile(st.Profile, st.OSFamily, st.Model)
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

func (st DeviceState) asaSSLVPNEnabled() bool {
	if st.WebUI.ASASSLVPN != nil {
		return *st.WebUI.ASASSLVPN
	}
	return st.effectiveOSFamily() == OSFamilyASA
}

func (st DeviceState) iseWebUIEnabled() bool {
	if st.WebUI.ISEWebUI != nil {
		return *st.WebUI.ISEWebUI
	}
	return st.effectiveOSFamily() == OSFamilyISE
}

func deterministicSerial(id, prefix string) string {
	if prefix == "" {
		prefix = "FCW"
	}
	sum := sha256.Sum256([]byte("simverse-cisco-serial:" + id))
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	// Cisco serial numbers are typically 11 alphanumeric characters (e.g., FCW2418A1B2).
	return prefix + "2418" + hexStr[:4]
}

func deterministicMAC(id string, index int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("simverse-cisco-mac:%s:%d", id, index)))
	// Cisco-style dotted hex (e.g., 0050.56ab.0102)
	return fmt.Sprintf("0050.%02x%02x.%02x%02x", sum[0], sum[1], sum[2], byte(index&0xff))
}

func deterministicUUID(id string) string {
	sum := sha256.Sum256([]byte("simverse-cisco-uuid:" + id))
	h := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], "4"+h[13:16], "8"+h[17:20], h[20:32])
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
		if iface.IPAddress != "unassigned" && iface.SubnetMask == "" {
			iface.SubnetMask = "255.255.255.0"
		}
		if iface.MACAddress == "" {
			iface.MACAddress = deterministicMAC(t.id, iface.Index)
		}
		ifaces[i] = iface
	}

	userAuthBanner := p.SSHUserAuthBanner
	if strings.Contains(userAuthBanner, "%s") {
		userAuthBanner = fmt.Sprintf(userAuthBanner, p.DefaultVersion)
	}

	patches := append([]string(nil), p.DefaultPatches...)
	opMode := ""
	if p.OSFamily == OSFamilyIOSXE {
		opMode = "Autonomous"
	}

	return DeviceState{
		Profile:        p.Name,
		OSFamily:       p.OSFamily,
		Hostname:       shortHost,
		Model:          p.Model,
		IOSVersion:     p.DefaultVersion,
		Version:        p.DefaultVersion,
		Build:          p.DefaultBuild,
		Image:          p.DefaultImage,
		Serial:         deterministicSerial(t.id, p.SerialPrefix),
		Patches:        patches,
		OperatingMode:  opMode,
		AsyncOSProduct: p.AsyncOSProduct,
		ViptelaType:    p.ViptelaType,
		Username:       "admin",
		Password:       "simverse",
		Community:      "public",
		Interfaces:     ifaces,
		ACLs: []string{
			"permit ip 10.10.0.0 0.0.255.255 any",
		},
		Services: ServiceConfig{
			HTTPS: boolPtr(true),
			HTTP:  boolPtr(true),
			SSH:   boolPtr(true),
			SNMP:  boolPtr(true),
		},
		SSH: SSHConfig{
			ServerVersion:  p.SSHServerVersion,
			UserAuthBanner: userAuthBanner,
		},
		SNMP: SNMPConfig{
			Enabled:     boolPtr(true),
			Community:   "public",
			SysLocation: "Simverse Lab Rack 1",
			SysContact:  "netops@simverse.local",
			SysObjectID: p.SysObjectID,
		},
		WebUI: WebUIConfig{
			ASASSLVPN: boolPtr(p.OSFamily == OSFamilyASA),
			ISEWebUI:  boolPtr(p.OSFamily == OSFamilyISE),
		},
	}
}

func (t *Twin) baselineState() DeviceState {
	return t.baselineStateForProfile(builtinProfiles[DefaultProfileName])
}

type seedPayload struct {
	Profile        string         `json:"profile"`
	OSFamily       string         `json:"os_family"`
	Hostname       string         `json:"hostname"`
	Model          string         `json:"model"`
	IOSVersion     string         `json:"ios_version"`
	Version        string         `json:"version"`
	Build          string         `json:"build"`
	Image          string         `json:"image"`
	Serial         string         `json:"serial"`
	Patches        []string       `json:"patches"`
	OperatingMode  string         `json:"operating_mode"`
	AsyncOSProduct string         `json:"asyncos_product"`
	ViptelaType    string         `json:"viptela_type"`
	Username       string         `json:"username"`
	Password       string         `json:"password"`
	Community      string         `json:"community"`
	Interfaces     []Interface    `json:"interfaces"`
	ACLs           []string       `json:"acls"`
	Services       *ServiceConfig `json:"services"`
	SSH            *SSHConfig     `json:"ssh"`
	SNMP           *SNMPConfig    `json:"snmp"`
	WebUI          *WebUIConfig   `json:"webui"`
	TLS            *TLSConfig     `json:"tls"`
}

func decodeSeed(data map[string]any) (seedPayload, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return seedPayload{}, err
	}
	var seed seedPayload
	if err := json.Unmarshal(raw, &seed); err != nil {
		return seedPayload{}, fmt.Errorf("decode cisco_ios seed: %w", err)
	}
	return seed, nil
}

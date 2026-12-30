package netservices

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// Profile defines software identity, default active ports, and SNMP metadata
// for an enterprise core network service appliance.
type Profile struct {
	ID              string
	Aliases         []string
	DisplayName     string
	Manufacturer    string
	Model           string
	ServiceRole     string
	SoftwareVersion string
	SysDescr        string
	SysObjectID     string
	DefaultLocation string

	EnableHTTP       bool
	EnableHTTPS      bool
	EnableSNMP       bool
	EnableSMTP       bool
	EnableSubmission bool
	EnableIMAP       bool
	EnableProxy      bool
	EnableRADIUSAuth bool
	EnableRADIUSAcct bool
	EnableTACACS     bool
}

var builtinProfiles = []Profile{
	{
		ID:               "mail_server",
		Aliases:          []string{"mail", "smtp", "imap", "postfix", "dovecot", "exchange"},
		DisplayName:      "Enterprise Mail Server (Postfix / Dovecot)",
		Manufacturer:     "Simverse Mail Systems",
		Model:            "Postfix 3.9 / Dovecot 2.3",
		ServiceRole:      "Mail Transfer & Mailbox Server",
		SoftwareVersion:  "3.9.1",
		SysDescr:         "Linux mail01 6.8.0 Postfix 3.9.1 / Dovecot 2.3.21 Enterprise Mail Server",
		SysObjectID:      ".1.3.6.1.4.1.8072.3.2.10",
		DefaultLocation:  "Data Center 1 - Messaging Cluster",
		EnableHTTP:       true,
		EnableHTTPS:      true,
		EnableSNMP:       true,
		EnableSMTP:       true,
		EnableSubmission: true,
		EnableIMAP:       true,
	},
	{
		ID:              "web_proxy",
		Aliases:         []string{"proxy", "squid", "forward_proxy", "squid_proxy"},
		DisplayName:     "Enterprise Forward Web Proxy (Squid 6.10)",
		Manufacturer:    "Squid Project",
		Model:           "Squid 6.10",
		ServiceRole:     "Forward Web Proxy",
		SoftwareVersion: "6.10",
		SysDescr:        "Squid 6.10 Enterprise Forward Web Proxy on Linux x86_64",
		SysObjectID:     ".1.3.6.1.4.1.3495.1",
		DefaultLocation: "Data Center 1 - Egress DMZ",
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
		EnableProxy:     true,
	},
	{
		ID:               "radius_aaa",
		Aliases:          []string{"radius", "aaa", "freeradius", "tacacs", "tacacs+"},
		DisplayName:      "Enterprise AAA Server (FreeRADIUS 3.2 + TACACS+)",
		Manufacturer:     "FreeRADIUS Project",
		Model:            "FreeRADIUS 3.2 / tac_plus",
		ServiceRole:      "RADIUS & TACACS+ AAA Server",
		SoftwareVersion:  "3.2.5",
		SysDescr:         "FreeRADIUS 3.2.5 + TACACS+ RFC 8907 Enterprise AAA Server",
		SysObjectID:      ".1.3.6.1.4.1.11344.1.1",
		DefaultLocation:  "Data Center 1 - Core Identity Tier",
		EnableHTTP:       true,
		EnableHTTPS:      true,
		EnableSNMP:       true,
		EnableRADIUSAuth: true,
		EnableRADIUSAcct: true,
		EnableTACACS:     true,
	},
	{
		ID:              "dhcp_ipam",
		Aliases:         []string{"ddi", "ipam", "infoblox", "nios", "dhcp"},
		DisplayName:     "Enterprise DDI / IPAM Server (Infoblox NIOS)",
		Manufacturer:    "Infoblox",
		Model:           "NIOS IB-4030",
		ServiceRole:     "DDI / IPAM Controller",
		SoftwareVersion: "9.0.4-51428",
		SysDescr:        "Infoblox NIOS 9.0.4-51428 IB-4030 DDI/IPAM Appliance (WAPI v2.12)",
		SysObjectID:     ".1.3.6.1.4.1.7779.1.1402",
		DefaultLocation: "Data Center 1 - Core Network Services",
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
	},
}

// DefaultProfileID is used when no profile is specified in configuration.
const DefaultProfileID = "mail_server"

// ResolveProfile returns the Profile matching name or alias, falling back to mail_server.
func ResolveProfile(name string) Profile {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return builtinProfiles[0]
	}
	for _, p := range builtinProfiles {
		if p.ID == norm {
			return p
		}
		for _, alias := range p.Aliases {
			if alias == norm {
				return p
			}
		}
	}
	return builtinProfiles[0]
}

// Profiles returns a copy of all built-in network services profiles.
func Profiles() []Profile {
	out := make([]Profile, len(builtinProfiles))
	copy(out, builtinProfiles)
	return out
}

func deterministicMAC(id, profile string) string {
	sum := sha256.Sum256([]byte("simverse:netservices:mac:" + id + ":" + profile))
	var prefix [3]byte
	switch profile {
	case "dhcp_ipam":
		prefix = [3]byte{0x00, 0x1A, 0x8C}
	default:
		prefix = [3]byte{0x02, 0x53, 0x56}
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		prefix[0], prefix[1], prefix[2], sum[0], sum[1], sum[2])
}

func deterministicSerial(id, profile string) string {
	sum := sha256.Sum256([]byte("simverse:netservices:serial:" + id + ":" + profile))
	n := binary.BigEndian.Uint32(sum[:4]) % 90000000
	switch profile {
	case "mail_server":
		return fmt.Sprintf("MAIL-%08d", n+10000000)
	case "web_proxy":
		return fmt.Sprintf("SQD6-%08d", n+10000000)
	case "radius_aaa":
		return fmt.Sprintf("AAA3-%08d", n+10000000)
	case "dhcp_ipam":
		return fmt.Sprintf("IB4030-%08d", n+10000000)
	default:
		return fmt.Sprintf("NSVC-%08d", n+10000000)
	}
}

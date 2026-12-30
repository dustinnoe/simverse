package ad_dc

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	DefaultProfileID = "windows_ad_2022"

	ProfileWindowsAD2022 = "windows_ad_2022"
	ProfileWindowsAD2019 = "windows_ad_2019"
	ProfileOpenLDAP      = "openldap"
)

// Profile defines the built-in identity, schema defaults, and active protocols
// for an Active Directory Domain Controller or OpenLDAP directory server.
type Profile struct {
	ID                  string
	DisplayName         string
	OSName              string
	OSVersion           string
	IsActiveDirectory   bool
	DefaultDomain       string
	DefaultNetBIOS      string
	DefaultBaseDN       string
	DefaultAdminUser    string
	DefaultAdminPass    string
	DomainFunctionality int
	ForestFunctionality int
	DCFunctionality     int
	VendorName          string
	VendorVersion       string
	SysDescr            string
	SysObjectID         string
	EnableHTTP          bool
	EnableHTTPS         bool
	EnableLDAP          bool
	EnableLDAPS         bool
	EnableKerberos      bool
	EnableSNMP          bool
	EnableADCS          bool
}

var builtinProfiles = map[string]Profile{
	ProfileWindowsAD2022: {
		ID:                  ProfileWindowsAD2022,
		DisplayName:         "Windows Server 2022 AD DS Domain Controller",
		OSName:              "Windows Server 2022 Datacenter",
		OSVersion:           "10.0 (20348)",
		IsActiveDirectory:   true,
		DefaultDomain:       "corp.simverse",
		DefaultNetBIOS:      "CORP",
		DefaultBaseDN:       "DC=corp,DC=simverse",
		DefaultAdminUser:    "Administrator",
		DefaultAdminPass:    "Simverse123!",
		DomainFunctionality: 7,
		ForestFunctionality: 7,
		DCFunctionality:     7,
		VendorName:          "Microsoft Corporation",
		VendorVersion:       "Windows Server 2022 AD DS",
		SysDescr:            "Hardware: Intel64 Family 6 Model 85 Stepping 7 AT/AT COMPATIBLE - Software: Windows Version 10.0 (Build 20348 Multiprocessor Free) - Active Directory Domain Services",
		SysObjectID:         ".1.3.6.1.4.1.311.1.1.3.1.2",
		EnableHTTP:          true,
		EnableHTTPS:         true,
		EnableLDAP:          true,
		EnableLDAPS:         true,
		EnableKerberos:      true,
		EnableSNMP:          true,
		EnableADCS:          true,
	},
	ProfileWindowsAD2019: {
		ID:                  ProfileWindowsAD2019,
		DisplayName:         "Windows Server 2019 AD DS Domain Controller",
		OSName:              "Windows Server 2019 Datacenter",
		OSVersion:           "10.0 (17763)",
		IsActiveDirectory:   true,
		DefaultDomain:       "corp.simverse",
		DefaultNetBIOS:      "CORP",
		DefaultBaseDN:       "DC=corp,DC=simverse",
		DefaultAdminUser:    "Administrator",
		DefaultAdminPass:    "Simverse123!",
		DomainFunctionality: 7,
		ForestFunctionality: 7,
		DCFunctionality:     7,
		VendorName:          "Microsoft Corporation",
		VendorVersion:       "Windows Server 2019 AD DS",
		SysDescr:            "Hardware: Intel64 Family 6 Model 85 Stepping 4 AT/AT COMPATIBLE - Software: Windows Version 10.0 (Build 17763 Multiprocessor Free) - Active Directory Domain Services",
		SysObjectID:         ".1.3.6.1.4.1.311.1.1.3.1.2",
		EnableHTTP:          true,
		EnableHTTPS:         true,
		EnableLDAP:          true,
		EnableLDAPS:         true,
		EnableKerberos:      true,
		EnableSNMP:          true,
		EnableADCS:          true,
	},
	ProfileOpenLDAP: {
		ID:                  ProfileOpenLDAP,
		DisplayName:         "OpenLDAP 2.6 Enterprise Directory Server",
		OSName:              "Linux (OpenLDAP 2.6.8 / slapd)",
		OSVersion:           "2.6.8",
		IsActiveDirectory:   false,
		DefaultDomain:       "simverse.local",
		DefaultNetBIOS:      "SIMVERSE",
		DefaultBaseDN:       "dc=simverse,dc=local",
		DefaultAdminUser:    "admin",
		DefaultAdminPass:    "Simverse123!",
		DomainFunctionality: 0,
		ForestFunctionality: 0,
		DCFunctionality:     0,
		VendorName:          "OpenLDAP",
		VendorVersion:       "OpenLDAP 2.6.8",
		SysDescr:            "Linux slapd 6.1.0-21-amd64 #1 SMP Debian OpenLDAP 2.6.8",
		SysObjectID:         ".1.3.6.1.4.1.8072.3.2.10",
		EnableHTTP:          true,
		EnableHTTPS:         true,
		EnableLDAP:          true,
		EnableLDAPS:         true,
		EnableKerberos:      false,
		EnableSNMP:          true,
		EnableADCS:          false,
	},
}

// ResolveProfile returns the built-in Profile for id, defaulting to windows_ad_2022.
func ResolveProfile(id string) Profile {
	norm := strings.ToLower(strings.TrimSpace(id))
	switch norm {
	case "windows_ad_2022", "ad_2022", "win2022", "ad2022", "":
		return builtinProfiles[ProfileWindowsAD2022]
	case "windows_ad_2019", "ad_2019", "win2019", "ad2019":
		return builtinProfiles[ProfileWindowsAD2019]
	case "openldap", "openldap_2_6", "slapd", "ldap":
		return builtinProfiles[ProfileOpenLDAP]
	default:
		if p, ok := builtinProfiles[norm]; ok {
			return p
		}
		return builtinProfiles[DefaultProfileID]
	}
}

func deterministicDomainSID(id, domain string) string {
	sum := sha256.Sum256([]byte("simverse-ad-sid:" + strings.ToLower(strings.TrimSpace(id)) + ":" + strings.ToLower(strings.TrimSpace(domain))))
	p1 := binary.BigEndian.Uint32(sum[0:4])
	p2 := binary.BigEndian.Uint32(sum[4:8])
	p3 := binary.BigEndian.Uint32(sum[8:12])
	return fmt.Sprintf("S-1-5-21-%d-%d-%d", p1, p2, p3)
}

func domainToBaseDN(domain string, uppercase bool) string {
	parts := strings.Split(strings.Trim(strings.TrimSpace(domain), "."), ".")
	out := make([]string, 0, len(parts))
	prefix := "dc="
	if uppercase {
		prefix = "DC="
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, prefix+p)
		}
	}
	if len(out) == 0 {
		if uppercase {
			return "DC=corp,DC=simverse"
		}
		return "dc=simverse,dc=local"
	}
	return strings.Join(out, ",")
}

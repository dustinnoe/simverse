package ad_dc

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Active Directory userAccountControl bitmask flags (MS-ADTS 2.2.16).
const (
	UACAccountDisable      = 0x0002
	UACLockout             = 0x0010
	UACNormalAccount       = 0x0200
	UACWorkstationTrust    = 0x1000
	UACServerTrustAccount  = 0x2000
	UACDontExpirePassword  = 0x10000
	UACTrustedForDeleg     = 0x80000
	UACDontRequirePreauth  = 0x400000
	UACDefaultEnabledUser  = UACNormalAccount
	UACDefaultDisabledUser = UACNormalAccount | UACAccountDisable
)

// DomainConfig holds directory forest, domain, Kerberos realm, and ADCS metadata.
type DomainConfig struct {
	Name                string   `json:"name"`
	NetBIOS             string   `json:"netbios"`
	Realm               string   `json:"realm"`
	BaseDN              string   `json:"base_dn"`
	DNSHostName         string   `json:"dns_hostname"`
	ShortHostname       string   `json:"short_hostname"`
	DomainSID           string   `json:"domain_sid"`
	OSName              string   `json:"os_name"`
	OSVersion           string   `json:"os_version"`
	DomainFunctionality int      `json:"domain_functionality"`
	ForestFunctionality int      `json:"forest_functionality"`
	DCFunctionality     int      `json:"dc_functionality"`
	LockoutThreshold    int      `json:"lockout_threshold"`
	CAName              string   `json:"ca_name,omitempty"`
	CertTemplates       []string `json:"cert_templates,omitempty"`
	IssuedCerts         int      `json:"issued_certs,omitempty"`
}

// DirectoryUser represents an AD or OpenLDAP user principal.
type DirectoryUser struct {
	SAMAccountName     string   `json:"sam_account_name"`
	CN                 string   `json:"cn"`
	DN                 string   `json:"dn"`
	UID                string   `json:"uid,omitempty"`
	UserPrincipalName  string   `json:"user_principal_name,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	GivenName          string   `json:"given_name,omitempty"`
	SN                 string   `json:"sn,omitempty"`
	Mail               string   `json:"mail,omitempty"`
	Title              string   `json:"title,omitempty"`
	Department         string   `json:"department,omitempty"`
	Description        string   `json:"description,omitempty"`
	Password           string   `json:"password,omitempty"`
	UserAccountControl int      `json:"user_account_control"`
	Enabled            bool     `json:"enabled"`
	Locked             bool     `json:"locked"`
	FailedLogins       int      `json:"failed_logins"`
	MemberOf           []string `json:"member_of,omitempty"`
	SPNs               []string `json:"spns,omitempty"`
	SID                string   `json:"sid,omitempty"`
	WhenCreated        string   `json:"when_created,omitempty"`
	WhenChanged        string   `json:"when_changed,omitempty"`
}

// DirectoryGroup represents an AD security/distribution group or OpenLDAP groupOfNames.
type DirectoryGroup struct {
	CN             string   `json:"cn"`
	SAMAccountName string   `json:"sam_account_name"`
	DN             string   `json:"dn"`
	Description    string   `json:"description,omitempty"`
	GroupType      int      `json:"group_type"`
	Members        []string `json:"members,omitempty"`
	SID            string   `json:"sid,omitempty"`
}

// DirectoryComputer represents a domain-joined workstation, server, or domain controller.
type DirectoryComputer struct {
	CN                     string   `json:"cn"`
	SAMAccountName         string   `json:"sam_account_name"`
	DN                     string   `json:"dn"`
	DNSHostName            string   `json:"dns_hostname,omitempty"`
	OperatingSystem        string   `json:"operating_system,omitempty"`
	OperatingSystemVersion string   `json:"operating_system_version,omitempty"`
	Description            string   `json:"description,omitempty"`
	UserAccountControl     int      `json:"user_account_control"`
	Enabled                bool     `json:"enabled"`
	SPNs                   []string `json:"spns,omitempty"`
	SID                    string   `json:"sid,omitempty"`
}

// DirectoryOU represents an LDAP Organizational Unit.
type DirectoryOU struct {
	Name        string `json:"name"`
	DN          string `json:"dn"`
	Description string `json:"description,omitempty"`
	ManagedBy   string `json:"managed_by,omitempty"`
}

// GroupPolicy represents an Active Directory Group Policy Object (GPO).
type GroupPolicy struct {
	ID            string         `json:"id"`
	DisplayName   string         `json:"display_name"`
	DN            string         `json:"dn"`
	Status        string         `json:"status"`
	VersionNumber int            `json:"version_number"`
	Links         []string       `json:"links,omitempty"`
	Settings      map[string]any `json:"settings,omitempty"`
}

// CustomEntry holds arbitrary LDAP entries added via LDAP AddRequest outside core object types.
type CustomEntry struct {
	DN         string              `json:"dn"`
	Attributes map[string][]string `json:"attributes"`
}

// SNMPConfig holds SNMPv1/v2c responder configuration.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
}

// ServicesConfig allows per-instance overrides of protocol listeners.
type ServicesConfig struct {
	HTTP     *bool `json:"http,omitempty"`
	HTTPS    *bool `json:"https,omitempty"`
	LDAP     *bool `json:"ldap,omitempty"`
	LDAPS    *bool `json:"ldaps,omitempty"`
	Kerberos *bool `json:"kerberos,omitempty"`
	SNMP     *bool `json:"snmp,omitempty"`
	ADCS     *bool `json:"adcs,omitempty"`
}

// TLSConfig configures optional self-signed DC TLS certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the full persisted state of an ad_dc twin.
type DeviceState struct {
	Profile       string              `json:"profile"`
	Domain        DomainConfig        `json:"domain"`
	AuthRequired  bool                `json:"auth_required,omitempty"`
	OUs           []DirectoryOU       `json:"ous"`
	Users         []DirectoryUser     `json:"users"`
	Groups        []DirectoryGroup    `json:"groups"`
	Computers     []DirectoryComputer `json:"computers"`
	GPOs          []GroupPolicy       `json:"gpos,omitempty"`
	CustomEntries []CustomEntry       `json:"custom_entries,omitempty"`
	SNMP          SNMPConfig          `json:"snmp"`
	Services      ServicesConfig      `json:"services"`
	TLS           TLSConfig           `json:"tls"`
	NextRID       int                 `json:"next_rid"`
}

func boolPtr(v bool) *bool { return &v }

func (st *DeviceState) effectiveProfile() Profile {
	return ResolveProfile(st.Profile)
}

func (st *DeviceState) effectiveCommunity() string {
	if strings.TrimSpace(st.SNMP.Community) != "" {
		return st.SNMP.Community
	}
	return "public"
}

func (st *DeviceState) serviceEnabled(proto string) bool {
	p := st.effectiveProfile()
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http":
		if st.Services.HTTP != nil {
			return *st.Services.HTTP
		}
		return p.EnableHTTP
	case "https":
		if st.Services.HTTPS != nil {
			return *st.Services.HTTPS
		}
		return p.EnableHTTPS
	case "ldap":
		if st.Services.LDAP != nil {
			return *st.Services.LDAP
		}
		return p.EnableLDAP
	case "ldaps":
		if st.Services.LDAPS != nil {
			return *st.Services.LDAPS
		}
		return p.EnableLDAPS
	case "kerberos":
		if st.Services.Kerberos != nil {
			return *st.Services.Kerberos
		}
		return p.EnableKerberos
	case "snmp":
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return p.EnableSNMP
	case "adcs":
		if st.Services.ADCS != nil {
			return *st.Services.ADCS
		}
		return p.EnableADCS
	default:
		return false
	}
}

func (st *DeviceState) syncGroupMemberships() {
	for i := range st.Users {
		st.Users[i].MemberOf = nil
		st.Users[i].syncUACFromFlags()
	}
	for i := range st.Groups {
		for _, memberDN := range st.Groups[i].Members {
			if idx := st.findUserIndexByDN(memberDN); idx >= 0 {
				if !containsFold(st.Users[idx].MemberOf, st.Groups[i].DN) {
					st.Users[idx].MemberOf = append(st.Users[idx].MemberOf, st.Groups[i].DN)
				}
			}
		}
	}
}

func (u *DirectoryUser) syncUACFromFlags() {
	if u.UserAccountControl == 0 {
		u.UserAccountControl = UACNormalAccount
	}
	if u.Enabled {
		u.UserAccountControl &^= UACAccountDisable
	} else {
		u.UserAccountControl |= UACAccountDisable
	}
	if u.Locked {
		u.UserAccountControl |= UACLockout
	} else {
		u.UserAccountControl &^= UACLockout
	}
}

func (u *DirectoryUser) syncFlagsFromUAC() {
	u.Enabled = (u.UserAccountControl & UACAccountDisable) == 0
	u.Locked = (u.UserAccountControl & UACLockout) != 0
}

func (st *DeviceState) allocSID() string {
	if st.NextRID < 1100 {
		st.NextRID = 1100
	}
	rid := st.NextRID
	st.NextRID++
	return fmt.Sprintf("%s-%d", st.Domain.DomainSID, rid)
}

func (st *DeviceState) findUserIndexByDN(dn string) int {
	for i := range st.Users {
		if strings.EqualFold(st.Users[i].DN, dn) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findUserIndexBySAM(sam string) int {
	target := strings.TrimSpace(sam)
	for i := range st.Users {
		if strings.EqualFold(st.Users[i].SAMAccountName, target) ||
			(st.Users[i].UID != "" && strings.EqualFold(st.Users[i].UID, target)) {
			return i
		}
	}
	return -1
}

// findUserIndexByIdentifier matches a user by DN, UPN, DOMAIN\user, sAMAccountName, uid, or CN.
func (st *DeviceState) findUserIndexByIdentifier(ident string) int {
	raw := strings.TrimSpace(ident)
	if raw == "" {
		return -1
	}
	// Exact DN match first.
	if idx := st.findUserIndexByDN(raw); idx >= 0 {
		return idx
	}
	// NetBIOS DOMAIN\user form.
	if parts := strings.SplitN(raw, `\`, 2); len(parts) == 2 {
		dom := strings.TrimSpace(parts[0])
		user := strings.TrimSpace(parts[1])
		if dom == "" || strings.EqualFold(dom, st.Domain.NetBIOS) || strings.EqualFold(dom, st.Domain.Name) {
			if idx := st.findUserIndexBySAM(user); idx >= 0 {
				return idx
			}
		}
	}
	// UPN user@domain form.
	if at := strings.IndexByte(raw, '@'); at > 0 {
		for i := range st.Users {
			if strings.EqualFold(st.Users[i].UserPrincipalName, raw) {
				return i
			}
		}
		localPart := raw[:at]
		domPart := raw[at+1:]
		if strings.EqualFold(domPart, st.Domain.Name) || strings.EqualFold(domPart, st.Domain.Realm) {
			if idx := st.findUserIndexBySAM(localPart); idx >= 0 {
				return idx
			}
		}
	}
	// Bare sAMAccountName / uid / CN.
	for i := range st.Users {
		if strings.EqualFold(st.Users[i].SAMAccountName, raw) ||
			(st.Users[i].UID != "" && strings.EqualFold(st.Users[i].UID, raw)) ||
			strings.EqualFold(st.Users[i].CN, raw) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findGroupIndexByDN(dn string) int {
	for i := range st.Groups {
		if strings.EqualFold(st.Groups[i].DN, dn) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findGroupIndexByName(name string) int {
	target := strings.TrimSpace(name)
	for i := range st.Groups {
		if strings.EqualFold(st.Groups[i].CN, target) ||
			strings.EqualFold(st.Groups[i].SAMAccountName, target) ||
			strings.EqualFold(st.Groups[i].DN, target) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findComputerIndexByDN(dn string) int {
	for i := range st.Computers {
		if strings.EqualFold(st.Computers[i].DN, dn) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findComputerIndexByName(name string) int {
	target := strings.TrimSpace(name)
	targetNoDollar := strings.TrimSuffix(target, "$")
	for i := range st.Computers {
		if strings.EqualFold(st.Computers[i].CN, target) ||
			strings.EqualFold(st.Computers[i].CN, targetNoDollar) ||
			strings.EqualFold(st.Computers[i].SAMAccountName, target) ||
			strings.EqualFold(st.Computers[i].DN, target) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findOUIndexByDN(dn string) int {
	for i := range st.OUs {
		if strings.EqualFold(st.OUs[i].DN, dn) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) findCustomIndexByDN(dn string) int {
	for i := range st.CustomEntries {
		if strings.EqualFold(st.CustomEntries[i].DN, dn) {
			return i
		}
	}
	return -1
}

func (st *DeviceState) hasDN(dn string) bool {
	return st.findUserIndexByDN(dn) >= 0 ||
		st.findGroupIndexByDN(dn) >= 0 ||
		st.findComputerIndexByDN(dn) >= 0 ||
		st.findOUIndexByDN(dn) >= 0 ||
		st.findCustomIndexByDN(dn) >= 0
}

func (st *DeviceState) isPrivilegedGroup(g DirectoryGroup) bool {
	n := strings.ToLower(strings.TrimSpace(g.CN))
	switch n {
	case "domain admins", "enterprise admins", "schema admins", "administrators", "account operators", "backup operators":
		return true
	default:
		return false
	}
}

func containsFold(slice []string, target string) bool {
	for _, s := range slice {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func removeFold(slice []string, target string) ([]string, bool) {
	out := make([]string, 0, len(slice))
	removed := false
	for _, s := range slice {
		if strings.EqualFold(s, target) {
			removed = true
			continue
		}
		out = append(out, s)
	}
	return out, removed
}

func baselineStateForProfile(id, hostname string, p Profile) DeviceState {
	shortHost := strings.SplitN(strings.TrimSpace(hostname), ".", 2)[0]
	if shortHost == "" {
		shortHost = id
	}
	shortUpper := strings.ToUpper(shortHost)
	domain := p.DefaultDomain
	netbios := p.DefaultNetBIOS
	realm := strings.ToUpper(domain)
	baseDN := p.DefaultBaseDN
	dnsHost := hostname
	if dnsHost == "" || !strings.Contains(dnsHost, ".") {
		dnsHost = strings.ToLower(shortHost) + "." + domain
	}
	sid := deterministicDomainSID(id, domain)
	now := time.Date(2025, 1, 15, 8, 0, 0, 0, time.UTC).Format(time.RFC3339)

	st := DeviceState{
		Profile: p.ID,
		Domain: DomainConfig{
			Name:                domain,
			NetBIOS:             netbios,
			Realm:               realm,
			BaseDN:              baseDN,
			DNSHostName:         dnsHost,
			ShortHostname:       shortUpper,
			DomainSID:           sid,
			OSName:              p.OSName,
			OSVersion:           p.OSVersion,
			DomainFunctionality: p.DomainFunctionality,
			ForestFunctionality: p.ForestFunctionality,
			DCFunctionality:     p.DCFunctionality,
			LockoutThreshold:    5,
			CAName:              fmt.Sprintf("%s-%s-CA", netbios, shortUpper),
			CertTemplates:       []string{"User", "Machine", "SubCA", "WebServer"},
			IssuedCerts:         12,
		},
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysContact:  "directory-ops@" + domain,
			SysLocation: "Core Datacenter",
		},
		NextRID: 1200,
	}

	if !p.IsActiveDirectory {
		st.Domain.CAName = ""
		st.Domain.CertTemplates = nil
		st.Domain.IssuedCerts = 0
		st.OUs = []DirectoryOU{
			{Name: "people", DN: "ou=people," + baseDN, Description: "Directory user accounts"},
			{Name: "groups", DN: "ou=groups," + baseDN, Description: "POSIX and LDAP groups"},
			{Name: "hosts", DN: "ou=hosts," + baseDN, Description: "Registered Linux and infrastructure hosts"},
		}
		adminDN := "cn=admin," + baseDN
		aliceDN := "uid=asmith,ou=people," + baseDN
		bobDN := "uid=bjones,ou=people," + baseDN
		svcDN := "uid=svc-ldap,ou=people," + baseDN
		disabledDN := "uid=former-emp,ou=people," + baseDN

		st.Users = []DirectoryUser{
			{
				SAMAccountName:     "admin",
				CN:                 "admin",
				DN:                 adminDN,
				UID:                "admin",
				UserPrincipalName:  "admin@" + domain,
				DisplayName:        "LDAP Directory Administrator",
				GivenName:          "Directory",
				SN:                 "Admin",
				Mail:               "admin@" + domain,
				Title:              "Directory Administrator",
				Department:         "Infrastructure",
				Description:        "OpenLDAP RootDN administrator",
				Password:           p.DefaultAdminPass,
				UserAccountControl: UACNormalAccount | UACDontExpirePassword,
				Enabled:            true,
				SID:                sid + "-500",
				WhenCreated:        now,
				WhenChanged:        now,
			},
			{
				SAMAccountName:     "asmith",
				CN:                 "Alice Smith",
				DN:                 aliceDN,
				UID:                "asmith",
				UserPrincipalName:  "asmith@" + domain,
				DisplayName:        "Alice Smith",
				GivenName:          "Alice",
				SN:                 "Smith",
				Mail:               "asmith@" + domain,
				Title:              "Staff Systems Engineer",
				Department:         "Platform Engineering",
				Description:        "Linux infrastructure engineer",
				Password:           "AlicePass123!",
				UserAccountControl: UACNormalAccount,
				Enabled:            true,
				SID:                sid + "-1101",
				WhenCreated:        now,
				WhenChanged:        now,
			},
			{
				SAMAccountName:     "bjones",
				CN:                 "Bob Jones",
				DN:                 bobDN,
				UID:                "bjones",
				UserPrincipalName:  "bjones@" + domain,
				DisplayName:        "Bob Jones",
				GivenName:          "Bob",
				SN:                 "Jones",
				Mail:               "bjones@" + domain,
				Title:              "Security Analyst",
				Department:         "Security Operations",
				Description:        "SOC analyst",
				Password:           "BobPass123!",
				UserAccountControl: UACNormalAccount,
				Enabled:            true,
				SID:                sid + "-1102",
				WhenCreated:        now,
				WhenChanged:        now,
			},
			{
				SAMAccountName:     "svc-ldap",
				CN:                 "LDAP Bind Service",
				DN:                 svcDN,
				UID:                "svc-ldap",
				UserPrincipalName:  "svc-ldap@" + domain,
				DisplayName:        "LDAP Bind Service",
				GivenName:          "Service",
				SN:                 "LDAP",
				Mail:               "svc-ldap@" + domain,
				Title:              "Service Account",
				Department:         "Infrastructure",
				Description:        "Read-only application directory bind account",
				Password:           "SvcLdap123!",
				UserAccountControl: UACNormalAccount | UACDontExpirePassword,
				Enabled:            true,
				SID:                sid + "-1103",
				WhenCreated:        now,
				WhenChanged:        now,
			},
			{
				SAMAccountName:     "former-emp",
				CN:                 "Former Employee",
				DN:                 disabledDN,
				UID:                "former-emp",
				UserPrincipalName:  "former-emp@" + domain,
				DisplayName:        "Former Employee",
				GivenName:          "Former",
				SN:                 "Employee",
				Mail:               "former-emp@" + domain,
				Title:              "Contractor",
				Department:         "External",
				Description:        "Offboarded contractor account",
				Password:           "Expired123!",
				UserAccountControl: UACDefaultDisabledUser,
				Enabled:            false,
				SID:                sid + "-1104",
				WhenCreated:        now,
				WhenChanged:        now,
			},
		}

		st.Groups = []DirectoryGroup{
			{
				CN:             "admins",
				SAMAccountName: "admins",
				DN:             "cn=admins,ou=groups," + baseDN,
				Description:    "Directory administrators",
				GroupType:      -2147483646,
				Members:        []string{adminDN, aliceDN},
				SID:            sid + "-512",
			},
			{
				CN:             "developers",
				SAMAccountName: "developers",
				DN:             "cn=developers,ou=groups," + baseDN,
				Description:    "Engineering and platform developers",
				GroupType:      -2147483646,
				Members:        []string{aliceDN, bobDN},
				SID:            sid + "-1110",
			},
		}

		st.Computers = []DirectoryComputer{
			{
				CN:                     shortUpper,
				SAMAccountName:         shortUpper + "$",
				DN:                     fmt.Sprintf("cn=%s,ou=hosts,%s", strings.ToLower(shortHost), baseDN),
				DNSHostName:            dnsHost,
				OperatingSystem:        p.OSName,
				OperatingSystemVersion: p.OSVersion,
				Description:            "Primary OpenLDAP Directory Server",
				UserAccountControl:     UACServerTrustAccount,
				Enabled:                true,
				SID:                    sid + "-1000",
			},
		}
		st.syncGroupMemberships()
		return st
	}

	// Active Directory Domain Controller defaults (Windows Server 2022 / 2019).
	st.OUs = []DirectoryOU{
		{Name: "Domain Controllers", DN: "OU=Domain Controllers," + baseDN, Description: "Default container for domain controllers"},
		{Name: "Employees", DN: "OU=Employees," + baseDN, Description: "Corporate workforce accounts"},
		{Name: "Service Accounts", DN: "OU=Service Accounts," + baseDN, Description: "Managed non-interactive service accounts"},
		{Name: "Workstations", DN: "OU=Workstations," + baseDN, Description: "Domain-joined employee endpoints"},
		{Name: "Servers", DN: "OU=Servers," + baseDN, Description: "Domain-joined member servers"},
	}

	adminDN := "CN=Administrator,CN=Users," + baseDN
	krbtgtDN := "CN=krbtgt,CN=Users," + baseDN
	jdoeDN := "CN=Jane Doe,OU=Employees," + baseDN
	asmithDN := "CN=Alex Smith,OU=Employees," + baseDN
	svcBackupDN := "CN=svc-backup,OU=Service Accounts," + baseDN
	svcSQLDN := "CN=svc-sql,OU=Service Accounts," + baseDN
	disabledDN := "CN=Taylor Offboarded,OU=Employees," + baseDN

	st.Users = []DirectoryUser{
		{
			SAMAccountName:     "Administrator",
			CN:                 "Administrator",
			DN:                 adminDN,
			UID:                "Administrator",
			UserPrincipalName:  "administrator@" + domain,
			DisplayName:        "Administrator",
			GivenName:          "Domain",
			SN:                 "Administrator",
			Mail:               "administrator@" + domain,
			Title:              "Built-in Domain Administrator",
			Department:         "IT Operations",
			Description:        "Built-in account for administering the computer/domain",
			Password:           p.DefaultAdminPass,
			UserAccountControl: UACNormalAccount | UACDontExpirePassword,
			Enabled:            true,
			SID:                sid + "-500",
			WhenCreated:        now,
			WhenChanged:        now,
		},
		{
			SAMAccountName:     "krbtgt",
			CN:                 "krbtgt",
			DN:                 krbtgtDN,
			UID:                "krbtgt",
			UserPrincipalName:  "krbtgt@" + domain,
			DisplayName:        "Key Distribution Center Service Account",
			Description:        "Key Distribution Center Service Account",
			Password:           "KrbTgt-Internal-Key-99!",
			UserAccountControl: UACDefaultDisabledUser,
			Enabled:            false,
			SPNs:               []string{"kadmin/changepw"},
			SID:                sid + "-502",
			WhenCreated:        now,
			WhenChanged:        now,
		},
		{
			SAMAccountName:     "jdoe",
			CN:                 "Jane Doe",
			DN:                 jdoeDN,
			UID:                "jdoe",
			UserPrincipalName:  "jdoe@" + domain,
			DisplayName:        "Jane Doe",
			GivenName:          "Jane",
			SN:                 "Doe",
			Mail:               "jdoe@" + domain,
			Title:              "Senior Systems Engineer",
			Department:         "IT Operations",
			Description:        "Infrastructure administrator",
			Password:           "Winter2025!",
			UserAccountControl: UACNormalAccount,
			Enabled:            true,
			SID:                sid + "-1104",
			WhenCreated:        now,
			WhenChanged:        now,
		},
		{
			SAMAccountName:     "asmith",
			CN:                 "Alex Smith",
			DN:                 asmithDN,
			UID:                "asmith",
			UserPrincipalName:  "asmith@" + domain,
			DisplayName:        "Alex Smith",
			GivenName:          "Alex",
			SN:                 "Smith",
			Mail:               "asmith@" + domain,
			Title:              "Helpdesk Analyst",
			Department:         "IT Support",
			Description:        "Tier 2 helpdesk support",
			Password:           "Spring2025!",
			UserAccountControl: UACNormalAccount,
			Enabled:            true,
			SID:                sid + "-1105",
			WhenCreated:        now,
			WhenChanged:        now,
		},
		{
			SAMAccountName:     "svc-backup",
			CN:                 "svc-backup",
			DN:                 svcBackupDN,
			UID:                "svc-backup",
			UserPrincipalName:  "svc-backup@" + domain,
			DisplayName:        "Backup Service Account",
			GivenName:          "Backup",
			SN:                 "Service",
			Mail:               "svc-backup@" + domain,
			Title:              "Service Account",
			Department:         "IT Operations",
			Description:        "Nightly backup agent service account",
			Password:           "BackupSvc2025!",
			UserAccountControl: UACNormalAccount | UACDontExpirePassword,
			Enabled:            true,
			SPNs:               []string{"BackupSvc/srv-app01." + domain},
			SID:                sid + "-1106",
			WhenCreated:        now,
			WhenChanged:        now,
		},
		{
			SAMAccountName:     "svc-sql",
			CN:                 "svc-sql",
			DN:                 svcSQLDN,
			UID:                "svc-sql",
			UserPrincipalName:  "svc-sql@" + domain,
			DisplayName:        "SQL Engine Service Account",
			GivenName:          "SQL",
			SN:                 "Service",
			Mail:               "svc-sql@" + domain,
			Title:              "Database Service Account",
			Department:         "Data Engineering",
			Description:        "MSSQL service account for production ERP",
			Password:           "SqlSvc2025!",
			UserAccountControl: UACNormalAccount | UACDontExpirePassword,
			Enabled:            true,
			SPNs:               []string{"MSSQLSvc/srv-sql01." + domain + ":1433"},
			SID:                sid + "-1107",
			WhenCreated:        now,
			WhenChanged:        now,
		},
		{
			SAMAccountName:     "toffboarded",
			CN:                 "Taylor Offboarded",
			DN:                 disabledDN,
			UID:                "toffboarded",
			UserPrincipalName:  "toffboarded@" + domain,
			DisplayName:        "Taylor Offboarded",
			GivenName:          "Taylor",
			SN:                 "Offboarded",
			Mail:               "toffboarded@" + domain,
			Title:              "Former Contractor",
			Department:         "Finance",
			Description:        "Disabled account following contractor offboarding",
			Password:           "OldPass2024!",
			UserAccountControl: UACDefaultDisabledUser,
			Enabled:            false,
			SID:                sid + "-1108",
			WhenCreated:        now,
			WhenChanged:        now,
		},
	}

	st.Groups = []DirectoryGroup{
		{
			CN:             "Domain Admins",
			SAMAccountName: "Domain Admins",
			DN:             "CN=Domain Admins,CN=Users," + baseDN,
			Description:    "Designated administrators of the domain",
			GroupType:      -2147483646,
			Members:        []string{adminDN, jdoeDN},
			SID:            sid + "-512",
		},
		{
			CN:             "Domain Users",
			SAMAccountName: "Domain Users",
			DN:             "CN=Domain Users,CN=Users," + baseDN,
			Description:    "All domain users",
			GroupType:      -2147483646,
			Members:        []string{adminDN, jdoeDN, asmithDN, svcBackupDN, svcSQLDN, disabledDN},
			SID:            sid + "-513",
		},
		{
			CN:             "Enterprise Admins",
			SAMAccountName: "Enterprise Admins",
			DN:             "CN=Enterprise Admins,CN=Users," + baseDN,
			Description:    "Designated administrators of the enterprise",
			GroupType:      -2147483640,
			Members:        []string{adminDN},
			SID:            sid + "-519",
		},
		{
			CN:             "IT Operations",
			SAMAccountName: "IT Operations",
			DN:             "CN=IT Operations,OU=Employees," + baseDN,
			Description:    "Infrastructure and datacenter engineering team",
			GroupType:      -2147483646,
			Members:        []string{jdoeDN, svcBackupDN},
			SID:            sid + "-1120",
		},
		{
			CN:             "Helpdesk",
			SAMAccountName: "Helpdesk",
			DN:             "CN=Helpdesk,OU=Employees," + baseDN,
			Description:    "Tier 1 and Tier 2 user support technicians",
			GroupType:      -2147483646,
			Members:        []string{asmithDN},
			SID:            sid + "-1121",
		},
	}

	st.Computers = []DirectoryComputer{
		{
			CN:                     shortUpper,
			SAMAccountName:         shortUpper + "$",
			DN:                     fmt.Sprintf("CN=%s,OU=Domain Controllers,%s", shortUpper, baseDN),
			DNSHostName:            dnsHost,
			OperatingSystem:        p.OSName,
			OperatingSystemVersion: p.OSVersion,
			Description:            "Primary Active Directory Domain Controller",
			UserAccountControl:     UACServerTrustAccount | UACTrustedForDeleg,
			Enabled:                true,
			SPNs: []string{
				"HOST/" + shortUpper,
				"HOST/" + dnsHost,
				"ldap/" + dnsHost,
				"ldap/" + domain,
				"GC/" + dnsHost + "/" + domain,
			},
			SID: sid + "-1000",
		},
		{
			CN:                     "WS-001",
			SAMAccountName:         "WS-001$",
			DN:                     "CN=WS-001,OU=Workstations," + baseDN,
			DNSHostName:            "ws-001." + domain,
			OperatingSystem:        "Windows 11 Enterprise",
			OperatingSystemVersion: "10.0 (22631)",
			Description:            "Corporate engineering workstation",
			UserAccountControl:     UACWorkstationTrust,
			Enabled:                true,
			SPNs:                   []string{"HOST/WS-001", "HOST/ws-001." + domain},
			SID:                    sid + "-1130",
		},
		{
			CN:                     "SRV-APP01",
			SAMAccountName:         "SRV-APP01$",
			DN:                     "CN=SRV-APP01,OU=Servers," + baseDN,
			DNSHostName:            "srv-app01." + domain,
			OperatingSystem:        p.OSName,
			OperatingSystemVersion: p.OSVersion,
			Description:            "Internal application and IIS server",
			UserAccountControl:     UACWorkstationTrust,
			Enabled:                true,
			SPNs:                   []string{"HOST/SRV-APP01", "HOST/srv-app01." + domain, "HTTP/srv-app01." + domain},
			SID:                    sid + "-1131",
		},
	}

	st.GPOs = []GroupPolicy{
		{
			ID:            "{31B2F340-016D-11D2-945F-00C04FB984F9}",
			DisplayName:   "Default Domain Policy",
			DN:            "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + baseDN,
			Status:        "Enabled",
			VersionNumber: 65540,
			Links:         []string{baseDN},
			Settings: map[string]any{
				"min_password_length":        12,
				"password_complexity":        true,
				"lockout_threshold":          5,
				"lockout_duration_minutes":   30,
				"kerberos_max_ticket_age_hr": 10,
			},
		},
		{
			ID:            "{6AC1786C-016F-11D2-945F-00C04FB984F9}",
			DisplayName:   "Default Domain Controllers Policy",
			DN:            "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System," + baseDN,
			Status:        "Enabled",
			VersionNumber: 65537,
			Links:         []string{"OU=Domain Controllers," + baseDN},
			Settings: map[string]any{
				"audit_account_logon":    "Success, Failure",
				"audit_directory_access": "Success, Failure",
				"ldap_server_signing":    "Require signing",
			},
		},
		{
			ID:            "{A8F4D210-7C31-4E9B-8123-5D0C7E941122}",
			DisplayName:   "Workstation Security Baseline",
			DN:            "CN={A8F4D210-7C31-4E9B-8123-5D0C7E941122},CN=Policies,CN=System," + baseDN,
			Status:        "Enabled",
			VersionNumber: 131074,
			Links:         []string{"OU=Workstations," + baseDN},
			Settings: map[string]any{
				"windows_defender_realtime": true,
				"smb_v1_disabled":           true,
				"firewall_domain_profile":   "Enabled",
			},
		},
	}

	st.syncGroupMemberships()
	return st
}

// ldapEntry is a normalized view of any directory object for LDAP Search evaluation.
type ldapEntry struct {
	DN    string
	Attrs map[string][]string
}

func (st *DeviceState) allLDAPEntries() []ldapEntry {
	p := st.effectiveProfile()
	entries := make([]ldapEntry, 0, 3+len(st.OUs)+len(st.Users)+len(st.Groups)+len(st.Computers)+len(st.GPOs)+len(st.CustomEntries))

	// Domain root entry.
	dcFirst := strings.SplitN(st.Domain.Name, ".", 2)[0]
	rootClasses := []string{"top", "domain", "domainDNS"}
	if !p.IsActiveDirectory {
		rootClasses = []string{"top", "dcObject", "organization"}
	}
	entries = append(entries, ldapEntry{
		DN: st.Domain.BaseDN,
		Attrs: map[string][]string{
			"objectClass":       rootClasses,
			"dc":                {dcFirst},
			"o":                 {st.Domain.NetBIOS},
			"name":              {dcFirst},
			"distinguishedName": {st.Domain.BaseDN},
			"objectSid":         {st.Domain.DomainSID},
		},
	})

	if p.IsActiveDirectory {
		entries = append(entries,
			ldapEntry{
				DN: "CN=Users," + st.Domain.BaseDN,
				Attrs: map[string][]string{
					"objectClass":       {"top", "container"},
					"cn":                {"Users"},
					"name":              {"Users"},
					"distinguishedName": {"CN=Users," + st.Domain.BaseDN},
					"description":       {"Default container for upgraded user accounts"},
				},
			},
			ldapEntry{
				DN: "CN=Computers," + st.Domain.BaseDN,
				Attrs: map[string][]string{
					"objectClass":       {"top", "container"},
					"cn":                {"Computers"},
					"name":              {"Computers"},
					"distinguishedName": {"CN=Computers," + st.Domain.BaseDN},
					"description":       {"Default container for upgraded computer accounts"},
				},
			},
		)
	}

	for _, ou := range st.OUs {
		attrs := map[string][]string{
			"objectClass":       {"top", "organizationalUnit"},
			"ou":                {ou.Name},
			"name":              {ou.Name},
			"distinguishedName": {ou.DN},
		}
		if ou.Description != "" {
			attrs["description"] = []string{ou.Description}
		}
		if ou.ManagedBy != "" {
			attrs["managedBy"] = []string{ou.ManagedBy}
		}
		entries = append(entries, ldapEntry{DN: ou.DN, Attrs: attrs})
	}

	for _, u := range st.Users {
		objClasses := []string{"top", "person", "organizationalPerson", "user"}
		if !p.IsActiveDirectory {
			objClasses = []string{"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"}
		}
		attrs := map[string][]string{
			"objectClass":        objClasses,
			"cn":                 {u.CN},
			"name":               {u.CN},
			"sAMAccountName":     {u.SAMAccountName},
			"distinguishedName":  {u.DN},
			"userAccountControl": {strconv.Itoa(u.UserAccountControl)},
		}
		if u.UID != "" {
			attrs["uid"] = []string{u.UID}
		} else {
			attrs["uid"] = []string{u.SAMAccountName}
		}
		if u.UserPrincipalName != "" {
			attrs["userPrincipalName"] = []string{u.UserPrincipalName}
		}
		if u.DisplayName != "" {
			attrs["displayName"] = []string{u.DisplayName}
		}
		if u.GivenName != "" {
			attrs["givenName"] = []string{u.GivenName}
		}
		if u.SN != "" {
			attrs["sn"] = []string{u.SN}
		}
		if u.Mail != "" {
			attrs["mail"] = []string{u.Mail}
		}
		if u.Title != "" {
			attrs["title"] = []string{u.Title}
		}
		if u.Department != "" {
			attrs["department"] = []string{u.Department}
		}
		if u.Description != "" {
			attrs["description"] = []string{u.Description}
		}
		if len(u.MemberOf) > 0 {
			attrs["memberOf"] = slices.Clone(u.MemberOf)
		}
		if len(u.SPNs) > 0 {
			attrs["servicePrincipalName"] = slices.Clone(u.SPNs)
		}
		if u.SID != "" {
			attrs["objectSid"] = []string{u.SID}
		}
		if u.Locked {
			attrs["lockoutTime"] = []string{"133800000000000000"}
		} else {
			attrs["lockoutTime"] = []string{"0"}
		}
		if u.WhenCreated != "" {
			attrs["whenCreated"] = []string{u.WhenCreated}
		}
		if u.WhenChanged != "" {
			attrs["whenChanged"] = []string{u.WhenChanged}
		}
		entries = append(entries, ldapEntry{DN: u.DN, Attrs: attrs})
	}

	for _, g := range st.Groups {
		objClasses := []string{"top", "group"}
		if !p.IsActiveDirectory {
			objClasses = []string{"top", "groupOfNames"}
		}
		attrs := map[string][]string{
			"objectClass":       objClasses,
			"cn":                {g.CN},
			"name":              {g.CN},
			"sAMAccountName":    {g.SAMAccountName},
			"distinguishedName": {g.DN},
			"groupType":         {strconv.Itoa(g.GroupType)},
		}
		if g.Description != "" {
			attrs["description"] = []string{g.Description}
		}
		if len(g.Members) > 0 {
			attrs["member"] = slices.Clone(g.Members)
		}
		if g.SID != "" {
			attrs["objectSid"] = []string{g.SID}
		}
		entries = append(entries, ldapEntry{DN: g.DN, Attrs: attrs})
	}

	for _, c := range st.Computers {
		objClasses := []string{"top", "person", "organizationalPerson", "user", "computer"}
		if !p.IsActiveDirectory {
			objClasses = []string{"top", "device", "ipHost"}
		}
		attrs := map[string][]string{
			"objectClass":        objClasses,
			"cn":                 {c.CN},
			"name":               {c.CN},
			"sAMAccountName":     {c.SAMAccountName},
			"distinguishedName":  {c.DN},
			"userAccountControl": {strconv.Itoa(c.UserAccountControl)},
		}
		if c.DNSHostName != "" {
			attrs["dNSHostName"] = []string{c.DNSHostName}
		}
		if c.OperatingSystem != "" {
			attrs["operatingSystem"] = []string{c.OperatingSystem}
		}
		if c.OperatingSystemVersion != "" {
			attrs["operatingSystemVersion"] = []string{c.OperatingSystemVersion}
		}
		if c.Description != "" {
			attrs["description"] = []string{c.Description}
		}
		if len(c.SPNs) > 0 {
			attrs["servicePrincipalName"] = slices.Clone(c.SPNs)
		}
		if c.SID != "" {
			attrs["objectSid"] = []string{c.SID}
		}
		entries = append(entries, ldapEntry{DN: c.DN, Attrs: attrs})
	}

	for _, gpo := range st.GPOs {
		attrs := map[string][]string{
			"objectClass":       {"top", "container", "groupPolicyContainer"},
			"cn":                {gpo.ID},
			"name":              {gpo.ID},
			"displayName":       {gpo.DisplayName},
			"distinguishedName": {gpo.DN},
			"versionNumber":     {strconv.Itoa(gpo.VersionNumber)},
		}
		entries = append(entries, ldapEntry{DN: gpo.DN, Attrs: attrs})
	}

	for _, ce := range st.CustomEntries {
		attrs := make(map[string][]string, len(ce.Attributes)+1)
		for k, vals := range ce.Attributes {
			attrs[k] = slices.Clone(vals)
		}
		if _, ok := attrs["distinguishedName"]; !ok {
			attrs["distinguishedName"] = []string{ce.DN}
		}
		entries = append(entries, ldapEntry{DN: ce.DN, Attrs: attrs})
	}

	return entries
}

// seedConfig represents configuration options accepted by Twin.Seed.
type seedConfig struct {
	Profile          string              `json:"profile"`
	Domain           string              `json:"domain"`
	NetBIOS          string              `json:"netbios"`
	Realm            string              `json:"realm"`
	BaseDN           string              `json:"base_dn"`
	Hostname         string              `json:"hostname"`
	AdminPassword    string              `json:"admin_password"`
	AuthRequired     *bool               `json:"auth_required"`
	LockoutThreshold *int                `json:"lockout_threshold"`
	CAName           string              `json:"ca_name"`
	CertTemplates    []string            `json:"cert_templates"`
	Community        string              `json:"community"`
	OUs              []DirectoryOU       `json:"ous"`
	Users            []DirectoryUser     `json:"users"`
	Groups           []DirectoryGroup    `json:"groups"`
	Computers        []DirectoryComputer `json:"computers"`
	GPOs             []GroupPolicy       `json:"gpos"`
	SNMP             *SNMPConfig         `json:"snmp"`
	Services         *ServicesConfig     `json:"services"`
	TLS              *TLSConfig          `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal ad_dc seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode ad_dc seed: %w", err)
	}
	return cfg, nil
}

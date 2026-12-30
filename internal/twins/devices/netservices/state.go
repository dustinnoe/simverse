package netservices

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Mailbox represents a local mail account hosted by the mail_server profile.
type Mailbox struct {
	Address     string `json:"address"`
	DisplayName string `json:"display_name,omitempty"`
	Password    string `json:"password,omitempty"`
}

// EmailMessage represents a persisted RFC 5322 email delivered via SMTP or REST.
type EmailMessage struct {
	ID         string   `json:"id"`
	UID        uint32   `json:"uid"`
	Mailbox    string   `json:"mailbox"`
	Folder     string   `json:"folder"` // "INBOX" | "Sent"
	From       string   `json:"from"`
	To         []string `json:"to"`
	Subject    string   `json:"subject"`
	Date       string   `json:"date"`
	MessageID  string   `json:"message_id"`
	Body       string   `json:"body"`
	Raw        string   `json:"raw,omitempty"`
	Flags      []string `json:"flags,omitempty"`
	AuthUser   string   `json:"auth_user,omitempty"`
	ReceivedAt string   `json:"received_at"`
}

// MailConfig stores mailboxes, delivered messages, and SMTP settings.
type MailConfig struct {
	Domain           string             `json:"domain"`
	SMTPAuthRequired bool               `json:"smtp_auth_required,omitempty"`
	Mailboxes        map[string]Mailbox `json:"mailboxes"`
	Messages         []EmailMessage     `json:"messages,omitempty"`
	NextUID          uint32             `json:"next_uid"`
	MessageSeq       uint64             `json:"message_seq"`
}

// ProxyLogEntry records an allowed or blocked forward web proxy request.
type ProxyLogEntry struct {
	ID          string `json:"id"`
	Timestamp   string `json:"timestamp"`
	ClientIP    string `json:"client_ip,omitempty"`
	Username    string `json:"username,omitempty"`
	Method      string `json:"method"`
	Host        string `json:"host"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	Action      string `json:"action"` // "ALLOWED" | "TUNNEL" | "DENIED" | "AUTH_REQUIRED"
	RuleMatched string `json:"rule_matched,omitempty"`
}

// ProxyConfig stores Squid forward web proxy policy and access logs.
type ProxyConfig struct {
	AuthRequired   bool            `json:"auth_required,omitempty"`
	Username       string          `json:"username,omitempty"`
	Password       string          `json:"password,omitempty"`
	BlockedDomains []string        `json:"blocked_domains,omitempty"`
	Logs           []ProxyLogEntry `json:"logs,omitempty"`
	LogSeq         uint64          `json:"log_seq"`
}

// AAAUser represents a RADIUS / TACACS+ subscriber account.
type AAAUser struct {
	Username       string `json:"username"`
	Password       string `json:"password,omitempty"`
	FilterID       string `json:"filter_id,omitempty"`
	ReplyMessage   string `json:"reply_message,omitempty"`
	PrivilegeLevel int    `json:"privilege_level,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
}

func (u AAAUser) isEnabled() bool {
	if u.Enabled == nil {
		return true
	}
	return *u.Enabled
}

// AccountingSession records a RADIUS (RFC 2866) or TACACS+ (RFC 8907) accounting event/session.
type AccountingSession struct {
	ID              string `json:"id"`
	Protocol        string `json:"protocol"` // "radius" | "tacacs+"
	SessionID       string `json:"session_id"`
	Username        string `json:"username"`
	StatusType      string `json:"status_type"` // "Start" | "Stop" | "Interim-Update" | "Accounting-On" | "Accounting-Off"
	NASIP           string `json:"nas_ip,omitempty"`
	NASIdentifier   string `json:"nas_identifier,omitempty"`
	CallingStation  string `json:"calling_station_id,omitempty"`
	InputOctets     uint32 `json:"input_octets,omitempty"`
	OutputOctets    uint32 `json:"output_octets,omitempty"`
	SessionTime     uint32 `json:"session_time,omitempty"`
	Command         string `json:"command,omitempty"`
	Timestamp       string `json:"timestamp"`
}

// RADIUSConfig stores RADIUS and TACACS+ shared secrets, users, and accounting logs.
type RADIUSConfig struct {
	SharedSecret string              `json:"shared_secret"`
	TACACSSecret string              `json:"tacacs_secret,omitempty"`
	Users        map[string]AAAUser  `json:"users"`
	Accounting   []AccountingSession `json:"accounting,omitempty"`
	AcctSeq      uint64              `json:"acct_seq"`
}

// IPAMNetwork represents an Infoblox WAPI v2.12 network object.
type IPAMNetwork struct {
	Ref         string            `json:"_ref"`
	Network     string            `json:"network"`
	NetworkView string            `json:"network_view"`
	Comment     string            `json:"comment,omitempty"`
	ExtAttrs    map[string]string `json:"extattrs,omitempty"`
}

// DHCPLease represents an Infoblox WAPI v2.12 DHCP lease object.
type DHCPLease struct {
	Ref            string `json:"_ref"`
	Address        string `json:"address"`
	Hardware       string `json:"hardware"`
	ClientHostname string `json:"client_hostname,omitempty"`
	BindingState   string `json:"binding_state"` // "ACTIVE" | "FREE" | "EXPIRED"
	Network        string `json:"network,omitempty"`
	NetworkView    string `json:"network_view"`
	Starts         string `json:"starts,omitempty"`
	Ends           string `json:"ends,omitempty"`
}

// DNSARecord represents an Infoblox WAPI v2.12 DNS A record object.
type DNSARecord struct {
	Ref      string `json:"_ref"`
	Name     string `json:"name"`
	IPv4Addr string `json:"ipv4addr"`
	View     string `json:"view"`
	TTL      uint32 `json:"ttl,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// IPAMConfig stores Infoblox NIOS DDI / IPAM objects.
type IPAMConfig struct {
	Networks   []IPAMNetwork `json:"networks,omitempty"`
	Leases     []DHCPLease   `json:"leases,omitempty"`
	DNSRecords []DNSARecord  `json:"dns_records,omitempty"`
}

// SNMPConfig holds SNMPv1/v2c responder settings.
type SNMPConfig struct {
	Enabled     *bool  `json:"enabled,omitempty"`
	Community   string `json:"community,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysObjectID string `json:"sys_object_id,omitempty"`
	SysContact  string `json:"sys_contact,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`
}

// ServicesConfig allows per-instance overrides of active listeners.
type ServicesConfig struct {
	HTTP       *bool `json:"http,omitempty"`
	HTTPS      *bool `json:"https,omitempty"`
	SNMP       *bool `json:"snmp,omitempty"`
	SMTP       *bool `json:"smtp,omitempty"`
	Submission *bool `json:"submission,omitempty"`
	IMAP       *bool `json:"imap,omitempty"`
	Proxy      *bool `json:"proxy,omitempty"`
	RADIUSAuth *bool `json:"radius_auth,omitempty"`
	RADIUSAcct *bool `json:"radius_acct,omitempty"`
	TACACS     *bool `json:"tacacs,omitempty"`
}

// TLSConfig configures optional vendor self-signed TLS certificates.
type TLSConfig struct {
	ApplianceCert bool `json:"appliance_cert,omitempty"`
}

// DeviceState is the full persisted state of a netservices device twin.
type DeviceState struct {
	Profile         string         `json:"profile"`
	Hostname        string         `json:"hostname"`
	FQDN            string         `json:"fqdn"`
	Manufacturer    string         `json:"manufacturer"`
	Model           string         `json:"model"`
	ServiceRole     string         `json:"service_role"`
	SoftwareVersion string         `json:"software_version"`
	Serial          string         `json:"serial"`
	MACAddress      string         `json:"mac_address"`
	Location        string         `json:"location"`
	Username        string         `json:"username"`
	Password        string         `json:"password"`
	AuthRequired    *bool          `json:"auth_required,omitempty"`
	Mail            MailConfig     `json:"mail"`
	Proxy           ProxyConfig    `json:"proxy"`
	RADIUS          RADIUSConfig   `json:"radius"`
	IPAM            IPAMConfig     `json:"ipam"`
	SNMP            SNMPConfig     `json:"snmp"`
	Services        ServicesConfig `json:"services"`
	TLS             TLSConfig      `json:"tls"`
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

func (st *DeviceState) isHTTPAuthRequired() bool {
	if st.AuthRequired != nil {
		return *st.AuthRequired
	}
	return st.Username != "" || st.Password != ""
}

func (st *DeviceState) effectiveRADIUSSecret() string {
	if strings.TrimSpace(st.RADIUS.SharedSecret) != "" {
		return st.RADIUS.SharedSecret
	}
	return "testing123"
}

func (st *DeviceState) effectiveTACACSSecret() string {
	if strings.TrimSpace(st.RADIUS.TACACSSecret) != "" {
		return st.RADIUS.TACACSSecret
	}
	return st.effectiveRADIUSSecret()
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
	case "snmp":
		if st.SNMP.Enabled != nil {
			return *st.SNMP.Enabled
		}
		if st.Services.SNMP != nil {
			return *st.Services.SNMP
		}
		return p.EnableSNMP
	case "smtp":
		if st.Services.SMTP != nil {
			return *st.Services.SMTP
		}
		return p.EnableSMTP
	case "submission":
		if st.Services.Submission != nil {
			return *st.Services.Submission
		}
		return p.EnableSubmission
	case "imap":
		if st.Services.IMAP != nil {
			return *st.Services.IMAP
		}
		return p.EnableIMAP
	case "proxy", "http_proxy", "squid":
		if st.Services.Proxy != nil {
			return *st.Services.Proxy
		}
		return p.EnableProxy
	case "radius_auth", "radius":
		if st.Services.RADIUSAuth != nil {
			return *st.Services.RADIUSAuth
		}
		return p.EnableRADIUSAuth
	case "radius_acct":
		if st.Services.RADIUSAcct != nil {
			return *st.Services.RADIUSAcct
		}
		return p.EnableRADIUSAcct
	case "tacacs", "tacacs+":
		if st.Services.TACACS != nil {
			return *st.Services.TACACS
		}
		return p.EnableTACACS
	default:
		return false
	}
}

func baselineStateForProfile(id, fqdn, ipStr string, p Profile) DeviceState {
	shortHost := strings.SplitN(fqdn, ".", 2)[0]
	if shortHost == "" {
		shortHost = id
	}
	if fqdn == "" {
		fqdn = id + ".net.simverse"
	}
	now := time.Date(2025, 1, 15, 9, 0, 0, 0, time.UTC).Format(time.RFC3339)

	welcomeRaw := strings.Join([]string{
		"From: postmaster@corp.simverse",
		"To: alice@corp.simverse",
		"Subject: Welcome to Simverse Enterprise Mail",
		"Date: Wed, 15 Jan 2025 09:00:00 +0000",
		"Message-ID: <welcome-0001@corp.simverse>",
		"",
		"Welcome to the corporate mail server.",
	}, "\r\n") + "\r\n"

	st := DeviceState{
		Profile:         p.ID,
		Hostname:        shortHost,
		FQDN:            fqdn,
		Manufacturer:    p.Manufacturer,
		Model:           p.Model,
		ServiceRole:     p.ServiceRole,
		SoftwareVersion: p.SoftwareVersion,
		Serial:          deterministicSerial(id, p.ID),
		MACAddress:      deterministicMAC(id, p.ID),
		Location:        p.DefaultLocation,
		Username:        "admin",
		Password:        "simverse",
		Mail: MailConfig{
			Domain: "corp.simverse",
			Mailboxes: map[string]Mailbox{
				"alice@corp.simverse": {
					Address:     "alice@corp.simverse",
					DisplayName: "Alice Rivera",
					Password:    "simverse",
				},
				"bob@corp.simverse": {
					Address:     "bob@corp.simverse",
					DisplayName: "Bob Chen",
					Password:    "simverse",
				},
				"secops@corp.simverse": {
					Address:     "secops@corp.simverse",
					DisplayName: "Security Operations",
					Password:    "simverse",
				},
			},
			Messages: []EmailMessage{
				{
					ID:         "msg-000001",
					UID:        1,
					Mailbox:    "alice@corp.simverse",
					Folder:     "INBOX",
					From:       "postmaster@corp.simverse",
					To:         []string{"alice@corp.simverse"},
					Subject:    "Welcome to Simverse Enterprise Mail",
					Date:       "Wed, 15 Jan 2025 09:00:00 +0000",
					MessageID:  "<welcome-0001@corp.simverse>",
					Body:       "Welcome to the corporate mail server.",
					Raw:        welcomeRaw,
					Flags:      []string{},
					ReceivedAt: now,
				},
			},
			NextUID:    2,
			MessageSeq: 1,
		},
		Proxy: ProxyConfig{
			AuthRequired:   false,
			Username:       "proxyuser",
			Password:       "simverse",
			BlockedDomains: []string{"malware.bad", "phishing.example", "c2.evil.test"},
			Logs:           []ProxyLogEntry{},
		},
		RADIUS: RADIUSConfig{
			SharedSecret: "testing123",
			TACACSSecret: "tacacs123",
			Users: map[string]AAAUser{
				"netadmin": {
					Username:       "netadmin",
					Password:       "simverse",
					FilterID:       "corp-netadmin",
					ReplyMessage:   "Welcome netadmin",
					PrivilegeLevel: 15,
					Enabled:        boolPtr(true),
				},
				"alice": {
					Username:       "alice",
					Password:       "simverse",
					FilterID:       "corp-vpn-users",
					ReplyMessage:   "Welcome alice",
					PrivilegeLevel: 1,
					Enabled:        boolPtr(true),
				},
			},
			Accounting: []AccountingSession{},
		},
		IPAM: IPAMConfig{
			Networks: []IPAMNetwork{
				{
					Ref:         makeNetworkRef("10.10.0.0/24", "default"),
					Network:     "10.10.0.0/24",
					NetworkView: "default",
					Comment:     "Corporate Workstation LAN",
				},
				{
					Ref:         makeNetworkRef("10.10.10.0/24", "default"),
					Network:     "10.10.10.0/24",
					NetworkView: "default",
					Comment:     "Server & Infrastructure VLAN",
				},
			},
			Leases: []DHCPLease{
				{
					Ref:            makeLeaseRef("10.10.0.50", "default"),
					Address:        "10.10.0.50",
					Hardware:       "52:54:00:12:34:50",
					ClientHostname: "ws-alice01",
					BindingState:   "ACTIVE",
					Network:        "10.10.0.0/24",
					NetworkView:    "default",
					Starts:         now,
					Ends:           "2025-01-16T09:00:00Z",
				},
			},
			DNSRecords: []DNSARecord{
				{
					Ref:      makeRecordARef("mail.corp.simverse", "10.10.10.25", "default"),
					Name:     "mail.corp.simverse",
					IPv4Addr: "10.10.10.25",
					View:     "default",
					TTL:      3600,
					Comment:  "Enterprise mail server",
				},
				{
					Ref:      makeRecordARef("proxy.corp.simverse", "10.10.10.31", "default"),
					Name:     "proxy.corp.simverse",
					IPv4Addr: "10.10.10.31",
					View:     "default",
					TTL:      3600,
					Comment:  "Enterprise forward proxy",
				},
			},
		},
		SNMP: SNMPConfig{
			Community:   "public",
			SysDescr:    p.SysDescr,
			SysObjectID: p.SysObjectID,
			SysContact:  "netops@simverse.local",
			SysLocation: p.DefaultLocation,
		},
	}

	if ipStr != "" && p.ID == "dhcp_ipam" {
		st.IPAM.DNSRecords = append(st.IPAM.DNSRecords, DNSARecord{
			Ref:      makeRecordARef(fqdn, ipStr, "default"),
			Name:     fqdn,
			IPv4Addr: ipStr,
			View:     "default",
			TTL:      3600,
			Comment:  "Infoblox NIOS Grid Master",
		})
	}

	return st
}

func makeNetworkRef(network, view string) string {
	if view == "" {
		view = "default"
	}
	return fmt.Sprintf("network/ZG5zLm5ldHdvcms:%s/%s", network, view)
}

func makeLeaseRef(address, view string) string {
	if view == "" {
		view = "default"
	}
	return fmt.Sprintf("lease/ZG5zLmxlYXNl:%s/%s", address, view)
}

func makeRecordARef(name, ipv4, view string) string {
	if view == "" {
		view = "default"
	}
	return fmt.Sprintf("record:a/ZG5zLmJpbmRfYQ:%s/%s/%s", strings.ToLower(strings.TrimSpace(name)), ipv4, view)
}

// seedConfig represents supported configuration fields accepted by Twin.Seed.
type seedConfig struct {
	Profile          string          `json:"profile"`
	Hostname         string          `json:"hostname"`
	Manufacturer     string          `json:"manufacturer"`
	Model            string          `json:"model"`
	SoftwareVersion  string          `json:"software_version"`
	Serial           string          `json:"serial"`
	MACAddress       string          `json:"mac_address"`
	Location         string          `json:"location"`
	Username         *string         `json:"username"`
	Password         *string         `json:"password"`
	AuthRequired     *bool           `json:"auth_required"`
	Community        string          `json:"community"`
	MailDomain       string          `json:"mail_domain"`
	SMTPAuthRequired *bool           `json:"smtp_auth_required"`
	Mailboxes        []Mailbox       `json:"mailboxes"`
	ProxyAuthReq     *bool           `json:"proxy_auth_required"`
	ProxyUsername    *string         `json:"proxy_username"`
	ProxyPassword    *string         `json:"proxy_password"`
	BlockedDomains   []string        `json:"blocked_domains"`
	SharedSecret     string          `json:"shared_secret"`
	TACACSSecret     string          `json:"tacacs_secret"`
	RADIUSUsers      []AAAUser       `json:"radius_users"`
	Networks         []IPAMNetwork   `json:"networks"`
	Leases           []DHCPLease     `json:"leases"`
	DNSRecords       []DNSARecord    `json:"dns_records"`
	SNMP             *SNMPConfig     `json:"snmp"`
	Services         *ServicesConfig `json:"services"`
	TLS              *TLSConfig      `json:"tls"`
}

func decodeSeed(data map[string]any) (seedConfig, error) {
	var cfg seedConfig
	if len(data) == 0 {
		return cfg, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return cfg, fmt.Errorf("marshal netservices seed: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("decode netservices seed: %w", err)
	}
	return cfg, nil
}

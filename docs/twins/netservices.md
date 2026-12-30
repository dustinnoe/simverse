# Core Enterprise Network Services Twin (`netservices`)

<div class="sv-banner" markdown="1">
The Core Enterprise Network Services twin (`internal/twins/devices/netservices`) simulates foundational corporate infrastructure appliances—SMTP/IMAP mail servers, Squid forward web proxies, FreeRADIUS + TACACS+ AAA servers, and Infoblox NIOS DDI/IPAM controllers—across **SMTP** (`:25/tcp`, `:587/tcp`), **IMAP4rev1** (`:143/tcp`), **Forward Web Proxy** (`:3128/tcp`), **RADIUS** (`:1812/udp`, `:1813/udp`), **TACACS+** (`:49/tcp`), **HTTP/HTTPS** (`:80`, `:443`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `netservices`</span> <span class="sv-pill">Default Profile: `mail_server`</span> <span class="sv-pill">Default Auth: `admin` / `simverse`</span>

All wire protocols and management APIs share a single persisted state record in the Simverse store (`device:<id>`). An email delivered over SMTP `:25` or `:587` is immediately readable over IMAP `:143` and `GET /api/v1/messages`; adding a domain via `POST /api/v1/proxy/rules` immediately triggers `403 Forbidden` (`X-Squid-Error: ERR_ACCESS_DENIED`) responses on proxy port `:3128`; and RADIUS or TACACS+ accounting packets are persisted to `GET /api/v1/radius/accounting`.

## Protocols & Ports

Each profile exposes only the listeners realistic for its infrastructure role. Individual services can also be toggled under `config.services`.

| Protocol | Port / Transport | Purpose |
| :--- | :--- | :--- |
| **SMTP / Submission** | `:25/tcp`, `:587/tcp` | ESMTP mail transfer (`EHLO`/`HELO`, `AUTH PLAIN`/`LOGIN`, `MAIL FROM`, `RCPT TO`, `DATA`, `RSET`, `NOOP`, `QUIT`) |
| **IMAP4rev1** | `:143/tcp` | Mailbox access (`CAPABILITY`, `LOGIN`, `LIST`, `SELECT`, `SEARCH`, `FETCH`, `NOOP`, `LOGOUT`) |
| **Forward Web Proxy** | `:3128/tcp` | Squid 6.10 HTTP proxy and `CONNECT` tunneling with optional `Proxy-Authorization: Basic` and domain blocklists |
| **RADIUS Auth** | `:1812/udp` | RFC 2865 `Access-Request` PAP MD5 password decryption and `Access-Accept` / `Access-Reject` response authentication |
| **RADIUS Acct** | `:1813/udp` | RFC 2866 `Accounting-Request` session logging and `Accounting-Response` authentication |
| **TACACS+** | `:49/tcp` | RFC 8907 binary TCP framing (unencrypted and MD5-obfuscated) for `AUTHEN`, `AUTHOR`, and `ACCT` |
| **HTTP / HTTPS** | `:80/tcp`, `:443/tcp` | Unified REST management API (`/api/v1/*`) and Infoblox NIOS WAPI v2.12 (`/wapi/v2.12/*`) |
| **SNMPv1/v2c** | `:161/udp` | MIB-II (`sysDescr`, `sysObjectID`, `sysUpTime`, `sysName`, `sysLocation`, `ifTable`) and `ENTITY-MIB` |

## Built-In Device Profiles

Set `config.profile` to choose the appliance persona, active listeners, software banners, and SNMP `sysObjectID`:

| Profile | Emulated Service | Active Ports | SNMP `sysObjectID` |
| :--- | :--- | :--- | :--- |
| `mail_server` *(default)* | Postfix 3.9 / Dovecot 2.3 Enterprise Mail Server | `:25/tcp`, `:587/tcp`, `:143/tcp`, `:80`, `:443`, `:161/udp` | `.1.3.6.1.4.1.8072.3.2.10` |
| `web_proxy` | Squid 6.10 Enterprise Forward Web Proxy | `:3128/tcp`, `:80`, `:443`, `:161/udp` | `.1.3.6.1.4.1.3495.1` |
| `radius_aaa` | FreeRADIUS 3.2 + TACACS+ Enterprise AAA Server | `:1812/udp`, `:1813/udp`, `:49/tcp`, `:80`, `:443`, `:161/udp` | `.1.3.6.1.4.1.11344.1.1` |
| `dhcp_ipam` | Infoblox NIOS IB-4030 DDI / IPAM Controller | `:80`, `:443`, `:161/udp` | `.1.3.6.1.4.1.7779.1.1402` |

## Minimal Scenario YAML

Declare one or more core network service appliances in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: mail01
    vendor: netservices
    ip: 10.10.10.25
    hostname: mail01.corp.simverse
    config:
      profile: mail_server
      mail_domain: corp.simverse
      smtp_auth_required: false

  - id: proxy01
    vendor: netservices
    ip: 10.10.10.31
    hostname: proxy01.corp.simverse
    config:
      profile: web_proxy
      blocked_domains:
        - malware.bad
        - c2.evil.test

  - id: aaa01
    vendor: netservices
    ip: 10.10.10.40
    hostname: aaa01.corp.simverse
    config:
      profile: radius_aaa
      shared_secret: testing123
      tacacs_secret: tacacs123

  - id: ipam01
    vendor: netservices
    ip: 10.10.10.53
    hostname: ipam01.corp.simverse
    config:
      profile: dhcp_ipam
```

## Configuration Options

All fields under `config` are optional; omitted fields inherit defaults from the selected `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `mail_server` | Service profile (`mail_server`, `web_proxy`, `radius_aaa`, `dhcp_ipam`) |
| `hostname` | `string` | short device hostname | Short hostname reported in SNMP `sysName` and `/api/v1/status` |
| `manufacturer` / `model` | `string` | profile default | Appliance vendor and model strings |
| `software_version` | `string` | profile default | Software version string |
| `location` | `string` | profile default | Installation location (also populates SNMP `sysLocation`) |
| `username` / `password` | `string` | `admin` / `simverse` | HTTP Basic Auth credentials for `/api/v1/*` and `/wapi/v2.12/*` |
| `auth_required` | `bool` | `true` when credentials set | Set `false` to allow unauthenticated REST/WAPI access |
| `community` | `string` | `public` | Shorthand for `snmp.community` |
| `mail_domain` | `string` | `corp.simverse` | Default email domain for `mail_server` |
| `smtp_auth_required` | `bool` | `false` | Require `AUTH PLAIN`/`AUTH LOGIN` before `MAIL FROM` on SMTP |
| `mailboxes` | `list` | `alice`, `bob`, `secops` | Initial mailbox accounts (`address`, `display_name`, `password`) |
| `proxy_auth_required` | `bool` | `false` | Require `Proxy-Authorization: Basic` on `:3128/tcp` |
| `proxy_username` / `proxy_password` | `string` | `proxyuser` / `simverse` | Credentials validated against `Proxy-Authorization: Basic` |
| `blocked_domains` | `list[string]` | `malware.bad`, `phishing.example`, `c2.evil.test` | Domains (exact and subdomains) blocked with `403 Forbidden` |
| `shared_secret` | `string` | `testing123` | RFC 2865 / RFC 2866 RADIUS shared secret |
| `tacacs_secret` | `string` | `tacacs123` | RFC 8907 TACACS+ shared secret used for MD5 body obfuscation |
| `radius_users` | `list` | `netadmin`, `alice` | AAA accounts (`username`, `password`, `filter_id`, `reply_message`, `privilege_level`, `enabled`) |
| `networks` / `leases` / `dns_records` | `list` | baseline corp subnets | Initial Infoblox WAPI `network`, `lease`, and `record:a` objects |
| `services` | `object` | profile defaults | Boolean toggles: `http`, `https`, `snmp`, `smtp`, `submission`, `imap`, `proxy`, `radius_auth`, `radius_acct`, `tacacs` |
| `tls.appliance_cert` | `bool` | `false` | Serve a self-signed appliance TLS certificate on `:443` instead of the Simverse Root CA |

## Wire Protocols & Examples

### SMTP (`:25/tcp`, `:587/tcp`) & IMAP4rev1 (`:143/tcp`)

SMTP greets with `220 <hostname> ESMTP Postfix (Simverse)`, advertises `SIZE`, `8BITMIME`, `PIPELINING`, and `AUTH PLAIN LOGIN` in `EHLO`, validates credentials against configured mailboxes, unstuffs dot-escaped `DATA` payloads until `\r\n.\r\n`, and persists delivered messages to recipient mailboxes (`INBOX`) and sender `Sent` logs. IMAP4rev1 immediately reflects every delivered email.

```bash
# Send an email over SMTP using curl
curl --url "smtp://10.10.10.25:25" \
  --mail-from "alice@corp.simverse" \
  --mail-rcpt "bob@corp.simverse" \
  --upload-file - <<'EOF'
From: alice@corp.simverse
To: bob@corp.simverse
Subject: Patch Window Reminder

Maintenance begins at 02:00 UTC.
EOF

# Inspect Bob's INBOX over IMAP4rev1
printf 'A1 LOGIN bob@corp.simverse simverse\r\nA2 SELECT INBOX\r\nA3 SEARCH ALL\r\nA4 FETCH 1 (BODY[HEADER])\r\nA5 LOGOUT\r\n' \
  | nc 10.10.10.25 143
```

### Forward Web Proxy (`:3128/tcp`)

The Squid 6.10 proxy accepts full-URI HTTP proxy requests (`GET http://host/path HTTP/1.1`) and `CONNECT host:port HTTP/1.1` tunnels. Requests matching `blocked_domains` (exact domain or any subdomain) receive `403 Forbidden` with `X-Squid-Error: ERR_ACCESS_DENIED 0` and emit a `security` (`warn`) telemetry event.

```bash
# Allowed forward proxy request
curl -x http://10.10.10.31:3128 http://docs.example.com/index.html

# Blocked domain (returns HTTP 403 + X-Squid-Error: ERR_ACCESS_DENIED)
curl -i -x http://10.10.10.31:3128 http://c2.malware.bad/beacon

# Dynamically block a new domain and inspect proxy logs
curl -u admin:simverse -X POST http://10.10.10.31/api/v1/proxy/rules \
  -H "Content-Type: application/json" -d '{"domain":"exfil.example"}'
curl -u admin:simverse http://10.10.10.31/api/v1/proxy/logs
```

### RADIUS (`:1812/udp`, `:1813/udp`) & TACACS+ (`:49/tcp`)

RADIUS implements RFC 2865 packet framing, MD5-based PAP `User-Password` decryption across single and multi-block passwords, and RFC 2865/2866 Response Authenticator signing. `Access-Accept` replies include `Reply-Message` (attribute `18`) and `Filter-Id` (attribute `11`). `Accounting-Request` packets persist session details and return `Accounting-Response`.

TACACS+ parses 12-byte RFC 8907 headers (`0xC0`/`0xC1`), supports both unencrypted (`flags & 0x01`) and MD5-obfuscated bodies, and handles `AUTHEN` (PAP and multi-step ASCII), `AUTHOR` (returning `priv-lvl=<n>`), and `ACCT` (persisted alongside RADIUS accounting).

```bash
# Test RADIUS PAP authentication with radtest (FreeRADIUS client)
radtest netadmin simverse 10.10.10.40 0 testing123

# Query persisted RADIUS and TACACS+ accounting sessions
curl -u admin:simverse http://10.10.10.40/api/v1/radius/accounting
```

### HTTP / HTTPS Management API & Infoblox WAPI (`:80`, `:443`)

| Endpoint | Methods | Description |
| :--- | :--- | :--- |
| `/api/v1/status` | `GET` | Service profile, active ports, software identity, and per-subsystem counts |
| `/api/v1/mailboxes` | `GET`, `POST`, `DELETE` | List, create, inspect (`/api/v1/mailboxes/<addr>`), or remove mailboxes |
| `/api/v1/messages` | `GET`, `POST`, `DELETE` | Query delivered/sent email logs (filter by `mailbox`, `folder`, `from`, `to`) or inject mail |
| `/api/v1/proxy/rules` | `GET`, `POST`, `DELETE` | Inspect, add, or remove Squid `blocked_domains` rules |
| `/api/v1/proxy/logs` | `GET`, `DELETE` | Query or clear persisted proxy access logs (filter by `action`, `host`) |
| `/api/v1/radius/users` | `GET`, `POST`, `DELETE` | Manage AAA subscribers (`username`, `password`, `filter_id`, `privilege_level`) |
| `/api/v1/radius/accounting` | `GET`, `DELETE` | Query or clear persisted RADIUS and TACACS+ accounting records |
| `/wapi/v2.12/network` | `GET`, `POST`, `PUT`, `DELETE` | Infoblox NIOS WAPI IPAM network CIDR objects (`_ref`, `network`, `network_view`, `comment`) |
| `/wapi/v2.12/lease` | `GET`, `POST`, `DELETE` | Infoblox NIOS WAPI DHCP leases (`_ref`, `address`, `hardware`, `client_hostname`, `binding_state`) |
| `/wapi/v2.12/record:a` | `GET`, `POST`, `PUT`, `DELETE` | Infoblox NIOS WAPI DNS A records (`_ref`, `name`, `ipv4addr`, `view`, `ttl`) |
| `/`, `/status`, `/healthz` | `GET` | Unauthenticated landing page and lightweight health/status endpoints |

```bash
# Infoblox WAPI v2.12: list networks, create a subnet, and add a DNS A record
curl -u admin:simverse "http://10.10.10.53/wapi/v2.12/network"

curl -u admin:simverse -X POST "http://10.10.10.53/wapi/v2.12/network" \
  -H "Content-Type: application/json" \
  -d '{"network":"10.20.0.0/24","comment":"App Tier VLAN"}'

curl -u admin:simverse -X POST "http://10.10.10.53/wapi/v2.12/record:a" \
  -H "Content-Type: application/json" \
  -d '{"name":"api.corp.simverse","ipv4addr":"10.20.0.10","ttl":600}'
```

### SNMPv1/v2c (`:161/udp`)

Responds to `GetRequest`, `GetNextRequest`, and `GetBulkRequest` queries matching `snmp.community` (default `public`), silently dropping mismatched community strings.

```bash
snmpwalk -v2c -c public 10.10.10.53 1.3.6.1.2.1.1
```

## Telemetry Events

When attached to a Simverse `TelemetryBus`, the `netservices` twin publishes structured events queryable via `GET /_admin/events` (see [Control Plane](../operate/control-plane.md)):

- **`auth` (`info`/`warn`)**: SMTP `AUTH`, IMAP `LOGIN`, RADIUS `Access-Accept`/`Access-Reject`, TACACS+ `AUTHEN`/`AUTHOR`, Proxy `407`, and HTTP Basic Auth `401` events.
- **`security` (`warn`)**: Forward web proxy policy blocks (`ERR_ACCESS_DENIED`) with client IP, host, URL, and matched domain rule.
- **`audit` (`info`)**: SMTP message deliveries, RADIUS and TACACS+ accounting sessions, mailbox/user/proxy-rule changes, and Infoblox WAPI network/lease/DNS mutations.
- **`syslog` (`info`)**: Allowed forward proxy HTTP requests and `CONNECT` tunnels.

## Persistence & Snapshots

All mutable state—mailboxes, email messages, proxy blocklists and access logs, AAA users and accounting records, and Infoblox WAPI networks, leases, and DNS A records—is persisted under `device:<id>` in the Simverse store (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or restoring a snapshot deterministically reverts all protocol listeners and state back to baseline.

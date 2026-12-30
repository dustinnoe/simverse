# Active Directory Domain Controller & LDAP Twin (`ad_dc`)

<div class="sv-banner" markdown="1">
The Active Directory Domain Controller & LDAP Directory twin (`internal/twins/devices/ad_dc`) simulates Windows Server 2022/2019 Active Directory Domain Services (AD DS) Domain Controllers and OpenLDAP 2.6 directory servers across **LDAP v3** (`:389/tcp`), **LDAPS** (`:636/tcp`), **Kerberos v5 KDC** (`:88/tcp` and `:88/udp`), **ADCS Web Enrollment & REST Admin HTTP/HTTPS** (`:80`, `:443`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `ad_dc`</span> <span class="sv-pill">Default Profile: `windows_ad_2022`</span> <span class="sv-pill">Default Admin: `Administrator` / `Simverse123!`</span>

All protocol surfaces read and mutate a single persisted directory state stored under `device:<id>`. Disabling an account via `POST /api/v1/users/jdoe/disable` or via an LDAP `ModifyRequest` on `userAccountControl` immediately causes subsequent LDAP simple binds to fail with `invalidCredentials (49)` and Kerberos `AS-REQ` exchanges to return `KDC_ERR_CLIENT_REVOKED (18)`.

## Protocols & Ports

Each profile enables the listeners appropriate for that directory server. Individual services can be toggled under `config.services`.

| Protocol | Port / Transport | Purpose |
| :--- | :--- | :--- |
| **LDAP v3** | `:389/tcp` | Pure-Go ASN.1/BER LDAPv3 server supporting RootDSE, Simple Bind, Search filters, Add, Modify, Delete, Unbind, and StartTLS (`1.3.6.1.4.1.1466.20037`) |
| **LDAPS** | `:636/tcp` | TLS-wrapped LDAP v3 using the Simverse CA certificate (or an optional self-signed DC certificate) |
| **Kerberos v5 KDC** | `:88/tcp`, `:88/udp` | RFC 4120 `AS-REQ` / `TGS-REQ` parsing (4-byte TCP length prefix and raw UDP datagrams) returning standards-compliant `KRB-ERROR` responses with pre-authentication `PA-DATA` |
| **HTTP** | `:80/tcp` | ADCS web enrollment (`/certsrv/`) and directory management REST API (`/api/v1/*`) |
| **HTTPS** | `:443/tcp` | TLS-wrapped ADCS web enrollment and REST API |
| **SNMPv1/v2c** | `:161/udp` | MIB-II (`sysDescr`, `sysObjectID`, `sysUpTime`, `sysName`, `sysLocation`, `ifTable`) |

## Built-In Profiles

Set `config.profile` to switch directory schema, default naming context, active ports, and OS identity:

| Profile | Emulated Server | Default Domain / Base DN | Active Ports | SNMP `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- |
| `windows_ad_2022` *(default)* | Windows Server 2022 AD DS Domain Controller | `corp.simverse` (`DC=corp,DC=simverse`) | `:80`, `:88/tcp+udp`, `:161/udp`, `:389`, `:443`, `:636` | `.1.3.6.1.4.1.311.1.1.3.1.2` |
| `windows_ad_2019` | Windows Server 2019 AD DS Domain Controller | `corp.simverse` (`DC=corp,DC=simverse`) | `:80`, `:88/tcp+udp`, `:161/udp`, `:389`, `:443`, `:636` | `.1.3.6.1.4.1.311.1.1.3.1.2` |
| `openldap` | OpenLDAP 2.6 Enterprise Directory Server (`slapd`) | `simverse.local` (`dc=simverse,dc=local`) | `:80`, `:161/udp`, `:389`, `:443`, `:636` | `.1.3.6.1.4.1.8072.3.2.10` |

## Minimal Scenario YAML

Declare one or more directory servers in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: dc01
    vendor: ad_dc
    ip: 10.10.0.10
    hostname: dc01.corp.simverse
    config:
      profile: windows_ad_2022
      domain: corp.simverse
      netbios: CORP
      admin_password: "Simverse123!"
      lockout_threshold: 5
      users:
        - sam_account_name: rchen
          cn: "Rachel Chen"
          password: "Autumn2025!"
          title: "Principal Security Engineer"
          department: "Security"
          enabled: true

  - id: ldap01
    vendor: ad_dc
    ip: 10.10.0.15
    hostname: ldap01.simverse.local
    config:
      profile: openldap
      admin_password: "Simverse123!"
```

## Configuration Options

All fields under `config` are optional; omitted fields inherit defaults from the chosen `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `windows_ad_2022` | Directory server profile (`windows_ad_2022`, `windows_ad_2019`, `openldap`) |
| `domain` | `string` | `corp.simverse` (AD) / `simverse.local` (OpenLDAP) | DNS domain name (also updates default `realm`, `base_dn`, UPNs, and mail addresses) |
| `netbios` | `string` | `CORP` / `SIMVERSE` | NetBIOS domain name accepted in `DOMAIN\user` binds |
| `realm` | `string` | uppercase `domain` | Kerberos v5 realm checked by the KDC on `:88` |
| `base_dn` | `string` | derived from `domain` | Root LDAP naming context (for example `DC=corp,DC=simverse`) |
| `hostname` | `string` | device hostname | FQDN reported in RootDSE `dnsHostName`, SNMP `sysName`, and ADCS status |
| `admin_password` | `string` | `Simverse123!` | Password for the built-in administrator (`Administrator` on AD, `admin` on OpenLDAP) |
| `auth_required` | `bool` | `false` | Require HTTP Basic Auth on `/api/v1/*` and `/certsrv/` (supplied Basic credentials are always validated) |
| `lockout_threshold` | `int` | `5` | Consecutive failed LDAP binds before an account is flagged locked (`UAC 0x0010`); set `0` to disable |
| `ca_name` | `string` | `<NETBIOS>-<HOST>-CA` | ADCS Certification Authority name shown on `/certsrv/` |
| `cert_templates` | `list` | `["User", "Machine", "SubCA", "WebServer"]` | Published ADCS certificate templates |
| `community` | `string` | `public` | Shorthand for `snmp.community` |
| `ous` | `list` | profile defaults | Additional or overridden Organizational Units (`name`, `dn`, `description`) |
| `users` | `list` | profile defaults | Additional or overridden user objects (`sam_account_name`, `cn`, `password`, `enabled`, `locked`, `spns`, `user_account_control`) |
| `groups` | `list` | profile defaults | Additional or overridden groups (`cn`, `description`, `members`) |
| `computers` | `list` | profile defaults | Additional or overridden computer objects (`cn`, `dns_hostname`, `operating_system`, `spns`) |
| `gpos` | `list` | profile defaults | Additional Group Policy Objects (`id`, `display_name`, `links`, `settings`) |
| `services` | `object` | profile defaults | Per-protocol boolean toggles: `http`, `https`, `ldap`, `ldaps`, `kerberos`, `snmp`, `adcs` |
| `tls.appliance_cert` | `bool` | `false` | Serve a self-signed DC certificate on `:443` and `:636` instead of the Simverse Root CA |

## Wire Protocols & Examples

### LDAP v3 (`:389/tcp`) & LDAPS (`:636/tcp`)

The LDAP server implements RFC 4511 BER framing directly in Go with no external C libraries:

- **Bind (`0x60`)**: Supports anonymous binds (for RootDSE discovery) and Simple Bind accepting full DN, UPN (`jdoe@corp.simverse`), NetBIOS (`CORP\jdoe`), or `sAMAccountName` / `uid`. Locked, disabled, or invalid credentials return `invalidCredentials (49)` with Active Directory `AcceptSecurityContext` data subcodes (`52e` bad password, `533` disabled, `775` locked out).
- **Search (`0x63`)**: Serves RootDSE (`baseObject=""`, `scope=base`) advertising `defaultNamingContext`, `rootDomainNamingContext`, `namingContexts`, `dnsHostName`, `supportedLDAPVersion: 3`, `domainFunctionality: 7`, and `forestFunctionality: 7`. Directory searches evaluate `present`, `equalityMatch`, `substrings`, `greaterOrEqual`, `lessOrEqual`, `and`, `or`, `not`, and Active Directory bitwise OIDs (`1.2.840.113556.1.4.803` and `1.2.840.113556.1.4.804`).
- **Write Operations**: `AddRequest` (`0x68`), `ModifyRequest` (`0x66` — including `userAccountControl`, `member`, `description`, `title`, `userPassword`, `unicodePwd`, `lockoutTime`, and `servicePrincipalName`), `DelRequest` (`0x4A`), `UnbindRequest` (`0x42`), and StartTLS (`1.3.6.1.4.1.1466.20037`).

```bash
# Query RootDSE anonymously
ldapsearch -x -H ldap://10.10.0.10:389 -b "" -s base "(objectClass=*)"

# Bind as a domain user over LDAPS and list Domain Admins
ldapsearch -x -H ldaps://10.10.0.10:636 \
  -D "jdoe@corp.simverse" -w "Winter2025!" \
  -b "DC=corp,DC=simverse" \
  "(&(objectClass=user)(memberOf=CN=Domain Admins,CN=Users,DC=corp,DC=simverse))" \
  sAMAccountName mail title

# Find disabled accounts using Active Directory bitwise AND matching rule
ldapsearch -x -H ldap://10.10.0.10:389 \
  -D 'CORP\Administrator' -w "Simverse123!" \
  -b "DC=corp,DC=simverse" \
  "(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))" \
  sAMAccountName userAccountControl
```

### Kerberos v5 KDC (`:88/tcp` & `:88/udp`)

The KDC parses RFC 4120 `AS-REQ` (`APPLICATION 10`) and `TGS-REQ` (`APPLICATION 12`) ASN.1 messages over TCP (with 4-byte big-endian length framing) and UDP. It validates realm, user/computer principal existence, account disable/lockout status, and Service Principal Names (SPNs), replying with standards-compliant `KRB-ERROR` (`APPLICATION 30`) messages:

- `KDC_ERR_PREAUTH_REQUIRED` (`25`): Principal exists and is active (includes `METHOD-DATA` `PA-ENC-TIMESTAMP` and `PA-ETYPE-INFO2` for AES256, AES128, and RC4-HMAC).
- `KDC_ERR_C_PRINCIPAL_UNKNOWN` (`6`): Client principal does not exist.
- `KDC_ERR_S_PRINCIPAL_UNKNOWN` (`7`): Target service principal (SPN) does not exist.
- `KDC_ERR_CLIENT_REVOKED` (`18`): Account is disabled or locked out.
- `KDC_ERR_WRONG_REALM` (`68`): Request realm does not match the controller's realm.

```bash
# Probe principal status against the KDC with kerbrute or kinit
kinit jdoe@CORP.SIMVERSE
```

### HTTP / HTTPS Admin API & ADCS (`:80` & `:443`)

| Endpoint | Methods | Description |
| :--- | :--- | :--- |
| `/certsrv/`, `/certsrv/status` | `GET` | ADCS Web Enrollment status page (HTML) and JSON metadata |
| `/certsrv/certnew.cer` | `GET` | Download PEM-encoded DC/ADCS CA certificate |
| `/certsrv/enroll` | `POST` | Issue a simulated certificate for a published template |
| `/api/v1/domain` | `GET` | Domain, realm, base DN, SID, functional levels, and object counts |
| `/api/v1/users` | `GET`, `POST` | List directory users (supports `?enabled=true|false` and `?q=`) or create a user |
| `/api/v1/users/{sam}` | `GET`, `DELETE` | Inspect or delete a user by `sAMAccountName` |
| `/api/v1/users/{sam}/disable` | `POST` | Disable user (`userAccountControl |= 0x0002`) |
| `/api/v1/users/{sam}/enable` | `POST` | Enable and unlock user |
| `/api/v1/users/{sam}/unlock` | `POST` | Clear account lockout and failed-login counter |
| `/api/v1/users/{sam}/reset-password` | `POST` | Reset password (`{"password":"...","unlock":true}`) |
| `/api/v1/groups` | `GET`, `POST` | List or create directory groups |
| `/api/v1/groups/{cn}/members` | `POST`, `DELETE` | Add or remove a member (`{"member":"asmith"}` or full DN) |
| `/api/v1/computers` | `GET`, `POST` | List or join computer accounts |
| `/api/v1/ous` | `GET` | List Organizational Units |
| `/api/v1/gpos` | `GET`, `POST` | List or create Group Policy Objects |

```bash
# Inspect domain metadata
curl -s http://10.10.0.10/api/v1/domain | jq .

# Disable a compromised user account
curl -s -X POST http://10.10.0.10/api/v1/users/jdoe/disable | jq '{sam_account_name, enabled, user_account_control}'

# Reset a user's password and clear lockout
curl -s -X POST http://10.10.0.10/api/v1/users/asmith/reset-password \
  -H "Content-Type: application/json" \
  -d '{"password":"RotatedPass2026!","unlock":true}'

# Add a user to Domain Admins (accepts sAMAccountName or full DN)
curl -s -X POST "http://10.10.0.10/api/v1/groups/Domain%20Admins/members" \
  -H "Content-Type: application/json" \
  -d '{"member":"asmith"}'

# Remove the user from Domain Admins
curl -s -X DELETE "http://10.10.0.10/api/v1/groups/Domain%20Admins/members" \
  -H "Content-Type: application/json" \
  -d '{"member":"asmith"}'
```

### SNMPv1/v2c (`:161/udp`)

Responds to `GetRequest`, `GetNextRequest`, and `GetBulkRequest` queries matching the configured community string (default `public`), silently dropping mismatched communities.

```bash
snmpwalk -v2c -c public 10.10.0.10 1.3.6.1.2.1.1
```

## Telemetry Events

When attached to a Simverse `TelemetryBus`, the `ad_dc` twin publishes structured events queryable via `GET /_admin/events` (see [Control Plane](../operate/control-plane.md)):

- **`auth` (`info`/`warn`)**: LDAP/LDAPS simple bind successes and failures (bad password, disabled account, lockout trigger), Kerberos `AS-REQ`/`TGS-REQ` validations (`KDC_ERR_PREAUTH_REQUIRED`, `KDC_ERR_C_PRINCIPAL_UNKNOWN`, `KDC_ERR_CLIENT_REVOKED`, `KDC_ERR_WRONG_REALM`), and HTTP Basic Auth rejections.
- **`audit` (`info`/`warn`)**: LDAP `Add`/`Modify`/`Delete` operations, REST API account disables, password resets, privileged group (`Domain Admins`, `Enterprise Admins`) membership changes, GPO creations, and ADCS certificate issuances.

## Persistence & Snapshots

All mutable directory state—users, passwords, lockout counters, group memberships, computers, OUs, GPOs, and ADCS issuance counts—is persisted under `device:<id>` in the Simverse store (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or restoring a snapshot deterministically restores baseline directory state across LDAP, LDAPS, Kerberos, HTTP/HTTPS, and SNMP.

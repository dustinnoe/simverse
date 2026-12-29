# Palo Alto PAN-OS Firewall & Panorama Twin

<span class="sv-pill">Default Device: `fw01` &middot; `10.10.0.1` &middot; `fw01.net.simverse`</span>

The Palo Alto twin emulates PAN-OS appliances across four synchronized management surfaces backed by the same persistent store:

- **HTTPS Management WebUI & XML API (`:443`)**: `/php/login.php`, `/unauth/php/change_password.php`, `/PAN_help/...`, `/api/`, and `/esp/restapi.esp` (for PAN-OS < 9.0), plus JSON diagnostics at `/status`.
- **Interactive & Exec SSH CLI (`:22`)**: Operational and configuration modes with PAN-OS Tab/Space/`?` completion, `show system info`, `show interface all|management`, VPN/GlobalProtect inspection, `| match` filtering, and candidate/running security policy edits.
- **SNMPv1/v2c (`:161/udp`)**: Standard MIB-II (`sysDescr`, `sysObjectID`, `sysUpTime`, `sysName`, `ifTable`) and Palo Alto `PAN-COMMON-MIB` (`1.3.6.1.4.1.25461.2.1.2.1.*`) objects.
- **Optional Appliance TLS Certificate**: Defaults to the Simverse Root CA; can switch to a self-signed certificate (`O=Palo Alto Networks, OU=Support`) for TLS-based scanner fingerprinting.

A security rule pushed and committed over the XML API immediately shows up in `show running security-policy` over SSH—and a rule modified over SSH immediately appears in XML API queries.

## Default Credentials

- **SSH & WebUI**: `admin` / `simverse`
- **XML API Key**: `SIMVERSE_PANOS_API_KEY` (or retrieve via `type=keygen`)
- **SNMP Community**: `public`

## Built-in Device Profiles

Rather than requiring separate twin types for each Palo Alto platform, set `profile` under `config` to hydrate consistent `model`, `family`, `system-mode`, `cloud-mode`, `multi-vsys`, default interfaces, SNMP `sysDescr`, and official `PAN-PRODUCTS-MIB` `sysObjectID` values from one source of truth. If `profile` is omitted and `model` is set, Simverse infers matching platform metadata automatically.

| Category | Built-in `profile` Values | `model` | `family` | `system-mode` | `sysObjectID` (`PAN-PRODUCTS-MIB`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **PA-Series Hardware** | `pa-220`, `pa-440`, `pa-820`, `pa-3220`, `pa-3420` *(default)*, `pa-5220`, `pa-5450`, `pa-7050` | `PA-220` .. `PA-7050` | `200` .. `7000` | *(omitted)* | `.1.3.6.1.4.1.25461.2.3.{38,54,36,43,62,24,57,31}` |
| **VM-Series Virtual** | `pa-vm` *(alias `vm-series`)*, `vm-50`, `vm-100`, `vm-200`, `vm-300`, `vm-500`, `vm-700`, `vm-1000-hv` | `PA-VM`, `VM-50` .. `VM-1000-HV` | `vm` | *(omitted)* | `.1.3.6.1.4.1.25461.2.3.29` |
| **Panorama** | `panorama` *(alias `panorama-vm`)*, `m-200`, `m-500`, `m-600`, `m-700` | `Panorama`, `M-200` .. `M-700` | `m` | `panorama` | `.1.3.6.1.4.1.25461.2.3.{7,40,35,39,59}` |
| **WildFire** | `wf-500` | `WF-500` | `wf` | *(omitted)* | `.1.3.6.1.4.1.25461.2.3.33` |

## Management WebUI & XML API (`:443`)

### WebUI Endpoints

| Path | Behavior |
| :--- | :--- |
| `GET /` | Returns `302 Found` with `Location: /php/login.php` |
| `GET /php/login.php` | Serves the PAN-OS/Panorama login page markup |
| `POST /php/login.php` | Authenticates `user` / `passwd`; displays the PAN-OS default-credentials warning when authenticated with `admin`/`admin` (or `webui.default_creds_warning: true`) |
| `GET /unauth/php/change_password.php` | Exposes `cfg.platform.model` and `cfg.platform.family` matching the active profile |
| `GET /PAN_help/en/wwhelp/wwhimpl/common/private/title.js` | Returns `<title>PAN_help</title>` on PAN-OS < 7.0 (or `webui.expose_pan_help: true`), otherwise redirects to `/php/logout.php` |
| `GET /status` | Returns a JSON summary of profile, version, interfaces, VPN config, and candidate/running rules |

Version-dependent WebUI behavior mirrors real PAN-OS releases automatically (and can be overridden under `config.webui`):

- **PAN-OS < 7.0**: Sends `Server: PanWeb Server/ -` and serves `/PAN_help/.../title.js`.
- **PAN-OS 7.0+**: Omits the `Server` header and redirects `/PAN_help/.../title.js` to `/php/logout.php`.
- **PAN-OS < 9.0**: Serves XML API requests on both `/esp/restapi.esp` and `/api/`.
- **PAN-OS 9.0+**: Serves XML API requests on `/api/` and returns `404` on `/esp/restapi.esp`.

### XML API (`/api/` and `/esp/restapi.esp`)

| Request Parameters | Behavior |
| :--- | :--- |
| `type=keygen&user=admin&password=simverse` | Returns the configured PAN-OS XML API key |
| `type=op&cmd=<show><system><info/></system></show>` | Returns the full `<system>` XML block (`hostname`, `ip-address`, `netmask`, `default-gateway`, `mac-address`, `uptime`, `family`, `model`, `serial`, `cloud-mode`, `sw-version`, `system-mode`, content versions) |
| `type=op&cmd=<show><running><security-policy/></running></show>` | Returns committed running security policy rules as XML |
| `type=config&action=get` | Returns running security policy rules |
| `type=config&action=set&element=<entry name="...">...</entry>` | Stages or updates a security rule in candidate configuration |
| `type=config&action=delete&xpath=...@name='...'` | Deletes a named security rule from candidate configuration |
| `type=commit` | Commits candidate rules to running configuration and increments job counter |

### Example: Block a C2 IP via XML API

```bash
# 1. Stage deny rule in candidate config
curl --cacert simverse-ca.pem -G -X POST https://fw01.net.simverse/api/ \
  --data-urlencode "type=config" \
  --data-urlencode "action=set" \
  --data-urlencode "key=SIMVERSE_PANOS_API_KEY" \
  --data-urlencode 'element=<entry name="block-c2"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>198.51.100.44</member></destination><action>deny</action></entry>'

# 2. Commit candidate config to running config
curl --cacert simverse-ca.pem -X POST \
  "https://fw01.net.simverse/api/?type=commit&key=SIMVERSE_PANOS_API_KEY"
```

## SSH CLI (`:22`)

Connect via standard OpenSSH (over WireGuard on `10.10.0.1:22`, or via the localhost fallback port from `GET /_admin/twins`). The SSH server advertises a PAN-OS-appropriate OpenSSH version banner (for example `SSH-2.0-OpenSSH_8.8` on PAN-OS 11.x) and supports an optional interactive login disclaimer prompt (`Do you accept and acknowledge the statement above ? (yes/no) : `).

```bash
ssh admin@10.10.0.1 "show system info"
```

Supported CLI commands (interactive or exec, with `| match <pattern>` pipe filtering on `show` commands):

- `show system info`
- `show interface all`
- `show interface management`
- `show running security-policy`
- `set cli pager off` / `set cli pager on`
- `set cli config-output-format set|default|xml`
- `configure`
- `show network tunnel` *(configuration mode)*
- `show network ike gateway` *(configuration mode)*
- `show global-protect global-protect-gateway` *(configuration mode)*
- `set rulebase security rules <name> from <z> to <z> source <src> destination <dst> action <allow|deny>`
- `delete rulebase security rules <name>`
- `commit`
- `exit` / `quit`

### Interactive Tab Completion, `Space` Expansion, and `?` Help

Interactive PTY sessions emulate PAN-OS operational (`admin@fw01>`) and configuration (`admin@fw01#`) CLI completion:

- **Inline `Tab` & immediate listing**: Unambiguous keywords complete inline on the same line. When multiple candidates match, the **first** `Tab` extends any common prefix and immediately prints a two-column table with descriptions (plus `<Enter>  Finish input` when the command is executable), then reprints the prompt and current line.
- **`Space` keyword expansion**: Pressing `Space` after an unambiguous static keyword prefix (such as `sh `, `conf `, or `fr `) expands the keyword inline, while leaving free-form values such as custom rule names untouched.
- **Immediate `?` & live-state candidates**: Pressing `?` displays matching keywords and live candidate rule names, zones, and `address_objects` without requiring Enter, filtering out `set rulebase security rules` clauses already present on the line.

## SNMP (`:161/udp`)

The Palo Alto twin responds to SNMPv1 and SNMPv2c `GetRequest`, `GetNextRequest`, and `GetBulkRequest` queries using the configured community string (default `public`).

| OID | Object | Example Value (`pa-3420`) |
| :--- | :--- | :--- |
| `1.3.6.1.2.1.1.1.0` | `sysDescr` | `Palo Alto Networks PA-3400 series firewall` *(or `Palo Alto Networks Panorama`)* |
| `1.3.6.1.2.1.1.2.0` | `sysObjectID` | `.1.3.6.1.4.1.25461.2.3.62` *(profile-specific `PAN-PRODUCTS-MIB` OID)* |
| `1.3.6.1.2.1.1.3.0` | `sysUpTime` | Live hundredths of a second since twin startup |
| `1.3.6.1.2.1.1.5.0` | `sysName` | Device hostname |
| `1.3.6.1.2.1.2.2.1.{2,7,8}.*` | `ifDescr` / `ifAdminStatus` / `ifOperStatus` | `mgmt` plus configured data-plane interfaces |
| `1.3.6.1.4.1.25461.2.1.2.1.1.0` | `panSysSwVersion` | `11.1.2-h3` |
| `1.3.6.1.4.1.25461.2.1.2.1.2.0` | `panSysHwVersion` | `PA-3420` |
| `1.3.6.1.4.1.25461.2.1.2.1.3.0` | `panSysSerialNumber` | `024101009912` |
| `1.3.6.1.4.1.25461.2.1.2.1.{7,8,9,10,17}.0` | App / AV / Threat / URL / WildFire versions | Configured security content versions |

## Scenario Configuration

One Palo Alto firewall (`fw01` at `10.10.0.1`) is registered automatically at startup. To declare firewalls, VM-Series instances, or Panorama servers in a scenario (or dynamically via `POST /_admin/twins/devices`), only `id`, `vendor` (`paloalto`, `panos`, or `pan-os`), and `ip` are required:

```yaml
devices:
  - id: fw01
    vendor: paloalto
    ip: 10.10.0.1
    config:
      profile: pa-3420
      version: 11.1.2-h2
      vpn:
        ipsec_tunnels:
          - name: Branch-VPN
            ike_gateway: Branch-GW
            tunnel_interface: tunnel.1
        ike_gateways:
          - name: Branch-GW
            peer_ip: 203.0.113.50
        globalprotect_gateways:
          - name: GlobalProtectGW
            tunnel_mode: true
            ip_pool: 10.200.0.10-10.200.0.100

  - id: pano01
    vendor: paloalto
    ip: 10.10.0.5
    config:
      profile: panorama
      version: 10.2.3
      tls:
        appliance_cert: true
```

### Supported `config` Fields

- **Identity & Platform**: `profile` *(default `pa-3420`)*, `hostname`, `model`, `family`, `version`, `serial`, `mac_address`, `netmask`, `default_gateway`, `cloud_mode`, `system_mode`, `operational_mode`, `multi_vsys`, `uptime`, `app_version`, `av_version`, `threat_version`, `wildfire_version`, `url_filtering_version`, `gp_client_version`, `logdb_version`.
- **Credentials & Policy**: `username` *(default `admin`)*, `password` *(default `simverse`)*, `api_key` *(default `SIMVERSE_PANOS_API_KEY`)*, `rules[]` (`name`, `from`, `to`, `source`, `destination`, `application`, `service`, `action`, `description`), `address_objects{}` (name-to-CIDR map).
- **Interfaces & VPN**: `interfaces[]` (`id`, `name`, `zone`, `vsys`, `forwarding`, `tag`, `ip_address`, `mac`, `speed`, `admin_up`), `vpn` (`ipsec_tunnels[]`, `ike_gateways[]`, `globalprotect_gateways[]`).
- **Protocol & Scanner Tuning**:
  - `services`: `{ ssh, https, snmp }` booleans (all default `true`; dynamically opens or closes listeners).
  - `webui`: `{ server_header, expose_pan_help, default_creds_warning, legacy_rest_api }`.
  - `ssh`: `{ server_version, login_disclaimer }`.
  - `snmp`: `{ community, sys_descr, sys_object_id, sys_location, sys_contact }` (or top-level `community` shorthand).
  - `tls`: `{ appliance_cert }` (when `true`, serves a self-signed certificate with `O=Palo Alto Networks, OU=Support`).

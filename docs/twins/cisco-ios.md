# Cisco Network Appliance Twin

<span class="sv-pill">Default Device: `sw01` &middot; `10.10.0.2` &middot; `sw01.net.simverse`</span>
<span class="sv-pill">10 Cisco OS Families &middot; 22 Built-in Profiles</span>

<div class="sv-banner" markdown="1">
One unified, profile-driven Cisco device twin covering **IOS, IOS XE, NX-OS, ASA, IOS XR, Firepower Threat Defense (FTD), Viptela SD-WAN, ISE (ADE-OS), AsyncOS (ESA/WSA/SMA), and Wireless LAN Controller (WLC)** across **SSH (`:22`)**, **SNMPv1/v2c (`:161/udp`)**, **HTTPS/HTTP WebUI (`:443`/`:80`)**, and optional self-signed Cisco appliance TLS certificates.
</div>

Changes applied over SSH—such as shutting down an access switch port to isolate a compromised workstation—are persisted to SQLite and immediately reflected in live SNMP MIB-II `ifAdminStatus` and `ifOperStatus` queries.

## Default Credentials

- **SSH / HTTP Basic Auth**: `admin` / `simverse`
- **SNMPv1/v2c Community**: `public`

## Built-in Profiles & OS Families

Select a profile with `config.profile` (or specify `config.os_family` / `config.model` to infer the matching family automatically). When omitted, the twin defaults to `ws-c3850-24p` (classic Cisco IOS `15.2(7)E8`).

| OS Family (`os_family`) | Built-in Profiles (`profile`) | Default Version | SSH Identification / Userauth Banner | Primary Detection Surfaces |
| :--- | :--- | :--- | :--- | :--- |
| **`ios`** | `ws-c3850-24p` *(default)*, `ws-c2960x-48fpd-l`, `c2921` | `15.2(7)E8`, `15.2(7)E9`, `15.7(3)M8` | `SSH-2.0-Cisco-1.25` | SSH (`show version`, `show running-config`), SNMP `sysDescr` + `CISCO-PRODUCTS-MIB` |
| **`ios_xe`** | `c9300-24p`, `isr4331`, `csr1000v`, `c8300-1n1s-4t2x` | `17.9.4a`, `17.6.5`, `17.3.6`, `17.12.2` | `SSH-2.0-Cisco-1.25` | SSH (`show version`, `show inventory`, `show idprom`, `show software authenticity running`), SNMP |
| **`nxos`** | `n9k-c93180yc-fx`, `n7k-c7010` | `10.3(4a)`, `8.4(8)` | `SSH-2.0-OpenSSH_7.4` + `Cisco Nexus 9000/7000 Switch` userauth banner | SSH (`show ver`, `show inventory`, `show interface`, `show install active`), SNMP |
| **`asa`** | `asa5525`, `asav` | `9.18(4)22`, `9.20(2)10` | `SSH-2.0-Cisco-1.25` | SSH (`show version`, `show inventory`, `show curpriv`), HTTPS `/+CSCOE+/logon.html`, SNMP |
| **`ios_xr`** | `asr9006`, `ncs5501` | `7.9.2`, `7.10.2` | `SSH-2.0-Cisco-2.0` | SSH (`show version \| utility head -n 20`, `show version brief`, `show platform`, `show inventory`), SNMP |
| **`ftd`** | `fpr2130`, `ftdv` | `7.4.1` (build `172`), `7.2.5` (build `208`) | `SSH-2.0-OpenSSH_8.4` + `Cisco Fire Linux OS` post-login banner | SSH (`show version`, `expert` shell), SNMP |
| **`viptela`** | `vedge-2000`, `vmanage` | `20.9.4` (build `511`), `20.12.2` (build `412`) | `SSH-2.0-OpenSSH_8.4` + `viptela <ver>` userauth banner | SSH (`paginate false;show system status`), SNMP |
| **`ise`** | `ise-3655` | `3.2.0.542` (patch `4`) | `SSH-2.0-OpenSSH_8.0` | SSH (`show version` with ADE-OS + patch blocks), HTTPS `/admin/login.jsp` & `/ise/mnt/api/Version`, SNMP |
| **`asyncos`** | `esa-c390v`, `wsa-s390v`, `sma-m390v` | `15.0.0-104`, `15.0.1-035`, `15.0.0-211` | `SSH-2.0-OpenSSH_8.0` + `AsyncOS` post-login banner | SSH (`version`), SNMP |
| **`wlc`** | `air-ct5520` | `8.10.190.0` | `SSH-2.0-CISCO_WLC` (supports `none` auth for AireOS enumeration) | SSH (`show run-config`, `show sysinfo`, `show inventory`), SNMP `Cisco Controller` + ENTITY-MIB |

!!! tip "Why SSH banners and userauth banners differ by OS family"
    Credentialed discovery and automation clients branch on the SSH identification string and pre-authentication banner (`SSH_MSG_USERAUTH_BANNER`) before choosing a shell handler. For example, IOS XR requires `-Cisco-2` in `ServerVersion`, NX-OS requires an OpenSSH identification string paired with a `Nexus <series> Switch` userauth banner, and Viptela uses a `viptela <version>` userauth banner. Each profile sets these values automatically, and you can override them under `config.ssh`.

## SSH CLI (`:22`)

The twin supports both interactive PTY sessions and non-interactive `exec` command strings across every OS family.

```bash
# Isolate a compromised workstation on GigabitEthernet1/0/2
ssh admin@10.10.0.2 "configure terminal; interface GigabitEthernet1/0/2; shutdown; end; show ip interface brief"
```

### IOS, IOS XE, NX-OS, ASA, and IOS XR Commands

- **Mode & session control**: `enable`, `disable`, `configure terminal` (`conf t`), `end`, `exit`, `quit`, `write memory` (`wr`), and silent pager controls (`terminal length 0`, `terminal width 0`, `terminal pager 0`, `no terminal pager`)
- **Inventory & diagnostics**: `show version` (and `show ver`, `show version brief`, plus `|` pipe filters such as `show version | utility head -n 20`), `show inventory`, `show privilege`, `show curpriv`, `show ip interface brief`, `show interface`, `show running-config` (`show running`, `show running-config all`), `show access-lists`, `show install active`, `show platform`, `show hardware`, `show idprom backplane|chassis`, `show software authenticity running`, `show software version`, `show vpn-sessiondb ratio protocol`
- **Configuration mutations**: `interface <name>`, `shutdown`, `no shutdown`, `description <text>`, and `deny ...` / `permit ...` (appends to `SIMVERSE-ACL`)

### Appliance-Specific CLIs

- **Firepower FTD (`ftd`)**: `>` prompt, `show version`, `show managers`, `show network`, `show inventory`, and `expert` (drops to a simulated Linux `user@host:~$ ` prompt supporting `uname -a`, `id`, and `exit`)
- **Viptela SD-WAN (`viptela`)**: `<host># ` prompt, strips `paginate false;` prefixes, and serves `show system status` and `show interface`
- **ISE ADE-OS (`ise`)**: `<host>/admin# ` prompt serving `show version` (including `Cisco Identity Services Engine Patch` blocks) and `show inventory`
- **AsyncOS (`asyncos`)**: `<host>> ` prompt serving `version` and `status` for ESA, WSA, and SMA
- **WLC AireOS (`wlc`)**: `(Cisco Controller) >` prompt serving `config paging disable`, `show run-config`, `show sysinfo`, and `show inventory`

### Interactive Tab Completion, `?` Help, and Abbreviations

Interactive PTY sessions on IOS-family profiles follow Cisco CLI semantics across User EXEC (`sw01>`), Privileged EXEC (`sw01#`), Global Config (`sw01(config)#`), and Interface Config (`sw01(config-if)#`):

- **`Tab` completion**: Reprints the prompt and expanded command on a new line for unambiguous matches (for example, `sh<Tab>` reprints `sw01#show `, and `interface gi<Tab>` expands the shared interface prefix `GigabitEthernet1/0/`). Ambiguous `Tab` presses emit a bell without printing a candidate list.
- **Immediate `?` help**: Pressing `?` prints compact matching keywords mid-word (`sw01#sh?`) or a two-column syntax table with `<cr>` after a space (`sw01#show ?`, `sw01(config)#interface ?` backed by live interfaces), then reprints the prompt and current input.
- **Unambiguous abbreviations & `Ctrl+Z`**: Commands accept unambiguous abbreviations on Enter (`sh ip int br`, `conf t`, `int gi1/0/2`, `no shut`), and `Ctrl+Z` exits configuration mode back to Privileged EXEC.

## Live SNMPv1/v2c Responder (`:161/udp`)

Supports `GetRequest`, `GetNextRequest`, and `GetBulkRequest` across MIB-II (`system` and `ifTable`) and RFC 4133 `ENTITY-MIB`:

| OID | MIB Name | Live Source |
| :--- | :--- | :--- |
| `.1.3.6.1.2.1.1.1.0` | `sysDescr` | OS-family-authentic Cisco banner (`Cisco IOS Software...`, `Cisco NX-OS(tm)...`, `Cisco Adaptive Security Appliance Version...`, `Cisco Controller`, etc.) |
| `.1.3.6.1.2.1.1.2.0` | `sysObjectID` | Per-model `CISCO-PRODUCTS-MIB` or `CISCO-ENTITY-VENDORTYPE-OID-MIB` OID |
| `.1.3.6.1.2.1.1.3.0` | `sysUpTime` | Process uptime in hundredths of a second |
| `.1.3.6.1.2.1.1.4.0` | `sysContact` | Configured `snmp.sys_contact` |
| `.1.3.6.1.2.1.1.5.0` | `sysName` | Device short hostname |
| `.1.3.6.1.2.1.1.6.0` | `sysLocation` | Configured `snmp.sys_location` |
| `.1.3.6.1.2.1.1.7.0` | `sysServices` | `78` (switches/routers) or `72` (security/management appliances) |
| `.1.3.6.1.2.1.2.1.0` | `ifNumber` | Count of configured interfaces |
| `.1.3.6.1.2.1.2.2.1.{2,7,8}.<idx>` | `ifDescr`, `ifAdminStatus`, `ifOperStatus` | Live interface names and `1` (up) / `2` (down) state |
| `.1.3.6.1.2.1.47.1.1.1.1.{2,10,11,13}.1` | `entPhysical{Descr,SoftwareRev,SerialNum,ModelName}` | Chassis description, version, serial number, and model (used by WLC and inventory scanners) |

```bash
# Verify GigabitEthernet1/0/2 flipped to down(2) via SNMPv2c
snmpget -v2c -c public 10.10.0.2 .1.3.6.1.2.1.2.2.1.7.2
```

## Management WebUI & TLS (`:443` / `:80`)

- **Diagnostics JSON**: Requests to `/` or `/status` return device identity (`profile`, `os_family`, `model`, `version`, `serial`, `interfaces`, `acls`).
- **Cisco ASA SSL VPN** *(enabled automatically for `asa` profiles)*: `GET /+CSCOE+/logon.html` serves an AnyConnect WebVPN login page (`action="/+webvpn+/index.html"` and `webvpnlogin` cookie setup).
- **Cisco ISE WebUI & MnT API** *(enabled automatically for `ise` profiles)*: `GET /admin/login.jsp` serves the ISE login page and `GET /ise/mnt/api/Version` returns the XML version payload after HTTP Basic Auth.
- **Appliance TLS Certificate** *(optional)*: Setting `config.tls.appliance_cert: true` serves a self-signed certificate with a Cisco subject (`O=Cisco Systems, Inc.` or `O=Cisco Systems Inc.` for NX-OS) instead of the Simverse Root CA.

## Scenario & Dynamic Configuration

One Cisco IOS switch (`sw01` at `10.10.0.2`) is registered automatically at startup. You can declare additional Cisco devices in a scenario YAML file or dynamically via `POST` / `PUT /_admin/twins/devices` using `vendor: cisco_ios` (or aliases `cisco`, `ios`, `ios_xe`, `nxos`, `asa`, `ios_xr`, `ftd`, `viptela`, `ise`, `asyncos`, `wlc`):

```yaml
devices:
  - id: sw01
    vendor: cisco_ios
    ip: 10.10.0.2

  - id: c9300-core
    vendor: cisco_ios
    ip: 10.10.0.20
    config:
      profile: c9300-24p
      version: "17.9.4a"

  - id: nx01
    vendor: cisco_nxos
    ip: 10.10.0.21
    config:
      profile: n9k-c93180yc-fx
      tls:
        appliance_cert: true

  - id: asa-edge
    vendor: cisco_asa
    ip: 10.10.0.22
    config:
      profile: asa5525
      version: "9.18(4)22"
```

### Supported `config` Fields

- **Identity**: `profile`, `os_family`, `hostname`, `model`, `version` *(alias `ios_version`)*, `build`, `image`, `serial`, `patches[]`, `operating_mode`, `asyncos_product`, `viptela_type`
- **Credentials & Networking**: `username` *(default `admin`)*, `password` *(default `simverse`)*, `community` *(default `public`)*, `interfaces[]` (`index`, `name`, `ip_address`, `subnet_mask`, `mac_address`, `admin_up`, `description`), `acls[]`
- **Services (`PortPolicyTwin`)**: `services.ssh`, `services.snmp`, `services.https`, `services.http`
- **Protocol Overrides**: `ssh.{server_version,userauth_banner,banner}`, `snmp.{enabled,community,sys_location,sys_contact,sys_object_id}`, `webui.{asa_ssl_vpn,ise_webui}`, `tls.appliance_cert`

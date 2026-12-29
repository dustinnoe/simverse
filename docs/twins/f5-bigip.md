# F5 BIG-IP / BIG-IQ Twin

<span class="sv-pill">Vendor: `f5_bigip` (`f5`, `bigip`, `bigiq`, `tmos`)</span>
<span class="sv-pill">10 Built-in Hardware &amp; Virtual Profiles</span>

<div class="sv-banner" markdown="1">
A unified, profile-driven **F5 BIG-IP and BIG-IQ (TMOS)** application delivery controller twin exposing **SSH (`:22`)** with both **TMSH** and **Advanced Shell (`bash`)**, **HTTPS (`:443`)** with **TMUI Web Management** and **iControl REST**, **SNMPv1/v2c (`:161/udp`)** with **MIB-II** and **`F5-BIGIP-SYSTEM-MIB`**, and optional self-signed appliance TLS certificates.
</div>

Virtual servers, load-balancing pools, and module provisioning levels are persisted to SQLite and synchronized live across TMSH commands and iControl REST API calls.

## Default Credentials

- **SSH / TMUI / iControl REST**: `admin` / `simverse`
- **SNMPv1/v2c Community**: `public`

## Built-in Profiles

Select a profile with `config.profile` (or infer one from `config.product` or `config.model`). Omitting `profile` defaults to `bigip-ve` (`BIG-IP Virtual Edition`, TMOS `17.1.1.3`).

| Profile (`profile`) | Product | Marketing Name | Platform ID | Default Version &amp; Build | `sysObjectID` | Default Modules |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`bigip-ve`** *(default)* | `BIG-IP` | `BIG-IP Virtual Edition` | `Z100` | `17.1.1.3` (`0.0.5`) | `.1.3.6.1.4.1.3375.2.1.3.4.43` | `ltm`, `asm`, `apm` |
| **`bigip-i2800`** | `BIG-IP` | `BIG-IP i2800` | `C117` | `16.1.4.2` (`0.0.4`) | `.1.3.6.1.4.1.3375.2.1.3.4.104` | `ltm` |
| **`bigip-i4800`** | `BIG-IP` | `BIG-IP i4800` | `C115` | `16.1.4.2` (`0.0.4`) | `.1.3.6.1.4.1.3375.2.1.3.4.106` | `ltm`, `afm` |
| **`bigip-i5800`** | `BIG-IP` | `BIG-IP i5800` | `C119` | `17.1.1.3` (`0.0.5`) | `.1.3.6.1.4.1.3375.2.1.3.4.109` | `ltm`, `asm`, `apm`, `avr` |
| **`bigip-i7800`** | `BIG-IP` | `BIG-IP i7800` | `C120` | `17.1.1.3` (`0.0.5`) | `.1.3.6.1.4.1.3375.2.1.3.4.111` | `ltm`, `asm`, `gtm` |
| **`bigip-i10800`** | `BIG-IP` | `BIG-IP i10800` | `C121` | `17.1.1.3` (`0.0.5`) | `.1.3.6.1.4.1.3375.2.1.3.4.113` | `ltm`, `asm`, `afm`, `gtm` |
| **`bigip-r5900`** | `BIG-IP` | `BIG-IP r5900` | `C130` | `17.1.2` (`0.0.8`) | `.1.3.6.1.4.1.3375.2.1.3.4.109` | `ltm`, `asm`, `afm` |
| **`bigip-r10900`** | `BIG-IP` | `BIG-IP r10900` | `C131` | `17.1.2` (`0.0.8`) | `.1.3.6.1.4.1.3375.2.1.3.4.113` | `ltm`, `asm`, `apm`, `gtm` |
| **`bigip-viprion-c2400`** | `BIG-IP` | `VIPRION C2400` | `S100` | `15.1.10.4` (`0.0.7`) | `.1.3.6.1.4.1.3375.2.1.3.4.42` | `ltm`, `asm`, `gtm` |
| **`bigiq-ve`** | `BIG-IQ` | `BIG-IQ Centralized Management` | `Z100` | `8.3.0` (`0.0.15`) | `.1.3.6.1.4.1.3375.2.1.3.4.43` | `cm` |

## SSH CLI (`:22`) — TMSH & Advanced Shell

Accounts default to **TMSH** (`admin@(lb01)(cfg-sync Standalone)(Active)(/Common)(tmos)# `). Set `config.ssh.default_shell: bash` to drop users directly into the **Advanced Shell** (`[admin@lb01:Active:Standalone] ~ # `).

```bash
# Inspect version and provisioned modules over SSH
ssh admin@10.10.0.30 "show sys version"
ssh admin@10.10.0.30 "list /sys provision"

# Disable a virtual server live (persisted and reflected immediately in iControl REST)
ssh admin@10.10.0.30 "modify ltm virtual vs-web-https disabled"
```

### Supported TMSH Commands

- **System & Hardware**: `show sys version` (`show /sys version`), `list sys provision` (`list /sys provision`), `show sys hardware`, `show sys failover` (`show cm failover-status`), `show sys clock`, `save sys config`
- **Local Traffic Manager (LTM)**: `list ltm virtual`, `show ltm virtual`, `list ltm pool`, `show ltm pool`, `modify ltm virtual <name> enabled|disabled`
- **Module Provisioning**: `modify sys provision <module> level <nominal|minimum|dedicated|none>`
- **Networking**: `list net self`, `show net interface`
- **Shell Switching & Linux Utilities**: `bash` (`run util bash`), `bash -c "<cmd>"`, `cat /VERSION`, `rpm -qa`, `uname -a`, `tmsh`, `quit` / `exit`

Interactive PTY sessions in TMSH also support `Tab` completion and immediate `?` syntax help, including dynamic completion for live virtual servers and provisioned modules.

## HTTPS TMUI & iControl REST API (`:443`)

### Configuration Utility (TMUI)

| Path | Behavior |
| :--- | :--- |
| `GET /` | `302 Found` redirect to `/tmui/login.jsp` |
| `GET /tmui/login.jsp` | BIG-IP / BIG-IQ Configuration Utility login page |
| `GET /tmui/Control/jspmap/tmui/system/device/properties_general.jsp` | System general properties page with product, version, build, and chassis serial |
| `GET /status` | Diagnostics JSON payload with device identity, modules, virtual servers, pools, and interfaces |

### iControl REST API

All `/mgmt/tm/*` endpoints accept either **HTTP Basic Auth** or an **`X-F5-Auth-Token`** header minted via `POST /mgmt/shared/authn/login`:

```bash
# Obtain an iControl REST token
TOKEN=$(curl -sk -X POST https://10.10.0.30/mgmt/shared/authn/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"simverse","loginProviderName":"tmos"}' | jq -r .token.token)

# Query system version and LTM virtual servers
curl -sk -H "X-F5-Auth-Token: $TOKEN" https://10.10.0.30/mgmt/tm/sys/version
curl -sk -H "X-F5-Auth-Token: $TOKEN" https://10.10.0.30/mgmt/tm/ltm/virtual
```

| Endpoint | Methods | Purpose |
| :--- | :--- | :--- |
| `/mgmt/shared/authn/login` | `POST` | Authenticate and mint an `X-F5-Auth-Token` |
| `/mgmt/tm/sys/version` | `GET` | `tm:sys:version:versionstats` (`nestedStats.entries`) |
| `/mgmt/tm/sys/hardware` | `GET` | Platform marketing name, platform ID, chassis serial, and base MAC |
| `/mgmt/tm/sys/provision` | `GET` | Provisioned TMOS modules and resource levels |
| `/mgmt/tm/ltm/virtual` | `GET`, `POST` | List or create LTM virtual servers |
| `/mgmt/tm/ltm/virtual/{name}` | `GET`, `PATCH`, `PUT`, `DELETE` | Inspect, enable/disable, update pool, or delete a virtual server (`~Common~<name>` supported) |
| `/mgmt/tm/ltm/pool` | `GET`, `POST` | List or create LTM load-balancing pools |
| `/mgmt/tm/ltm/pool/{name}` | `GET`, `DELETE` | Inspect or delete a pool |
| `/mgmt/tm/ltm/pool/{name}/members` | `GET` | List backend pool members and member states |

## Live SNMPv1/v2c Responder (`:161/udp`)

Supports `GetRequest`, `GetNextRequest`, and `GetBulkRequest` across standard MIB-II (`system` and `ifTable`) plus **`F5-BIGIP-SYSTEM-MIB`** (`1.3.6.1.4.1.3375.2.1.*`):

| OID | MIB Object | Live Source |
| :--- | :--- | :--- |
| `.1.3.6.1.2.1.1.1.0` | `sysDescr` | TMOS Linux kernel and product version string |
| `.1.3.6.1.2.1.1.2.0` | `sysObjectID` | Per-model `sysDeviceModelOIDs` (`.1.3.6.1.4.1.3375.2.1.3.4.*`) |
| `.1.3.6.1.4.1.3375.2.1.3.3.3.0` | `sysGeneralChassisSerialNum` | Device chassis serial number |
| `.1.3.6.1.4.1.3375.2.1.3.5.1.0` | `sysPlatformInfoName` | Platform hardware ID (`Z100`, `C119`, `S100`, etc.) |
| `.1.3.6.1.4.1.3375.2.1.3.5.2.0` | `sysPlatformInfoMarketingName` | Marketing name (`BIG-IP Virtual Edition`, `BIG-IP i5800`, etc.) |
| `.1.3.6.1.4.1.3375.2.1.4.1.0` | `sysProductName` | `BIG-IP` or `BIG-IQ` |
| `.1.3.6.1.4.1.3375.2.1.4.2.0` | `sysProductVersion` | TMOS software version (`17.1.1.3`, etc.) |
| `.1.3.6.1.4.1.3375.2.1.4.3.0` | `sysProductBuild` | Build number (`0.0.5`, etc.) |
| `.1.3.6.1.4.1.3375.2.1.4.4.0` | `sysProductEdition` | Edition string (`Point Release 3`, `Final`, etc.) |

## Scenario & Dynamic Configuration

F5 twins are loaded on demand via a scenario file or `POST` / `PUT /_admin/twins/devices` using `vendor: f5_bigip` (or aliases `f5`, `bigip`, `big-ip`, `bigiq`, `big-iq`, `tmos`):

```yaml
devices:
  - id: lb01
    vendor: f5_bigip
    ip: 10.10.0.30
    config:
      profile: bigip-i5800
      version: "17.1.1.3"
      modules:
        ltm: nominal
        asm: nominal
        apm: nominal
      tls:
        appliance_cert: true

  - id: bigiq01
    vendor: bigiq
    ip: 10.10.0.32
    config:
      profile: bigiq-ve
      version: "8.3.0"
```

### Supported `config` Fields

- **Identity**: `profile`, `product` (`BIG-IP` | `BIG-IQ`), `hostname`, `platform`, `marketing_name` *(alias `model`)*, `version`, `build`, `edition`, `hotfix`, `chassis_serial` *(alias `serial`)*, `failover_state`, `sync_status`
- **Credentials & Inventory**: `username` *(default `admin`)*, `password` *(default `simverse`)*, `community` *(default `public`)*, `modules{}` (`ltm`, `asm`, `apm`, `gtm`, `afm`, `avr`, `cm`, etc.), `pools[]`, `virtual_servers[]`, `self_ips[]`, `interfaces[]`, `rpm_packages[]`
- **Services (`PortPolicyTwin`)**: `services.ssh`, `services.https`, `services.http`, `services.snmp`
- **Protocol Overrides**: `ssh.{server_version,default_shell,banner}`, `snmp.{enabled,community,sys_location,sys_contact,sys_object_id}`, `tls.appliance_cert`

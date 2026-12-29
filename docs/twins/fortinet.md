# Fortinet FortiOS Twin (`fortinet`)

<div class="sv-banner" markdown="1">
The Fortinet twin (`internal/twins/devices/fortinet`) simulates Fortinet FortiOS appliances—including **FortiGate** hardware and VM firewalls, **FortiManager**, **FortiAnalyzer**, **FortiWeb**, and **FortiSwitch**—across **SSH CLI** (`:22`), **HTTPS WebUI + FortiOS REST API v2 + SSL VPN Portal** (`:443`), and **SNMPv1/v2c** (`:161/udp`). All protocols share one persistent SQLite state record.
</div>

<span class="sv-pill">Vendor aliases: `fortinet`, `fortigate`, `fortios`, `fortimanager`, `fortianalyzer`, `fortiweb`, `fortiswitch`</span>

## Built-In Hardware & Virtual Profiles

Specify `config.profile` in a scenario YAML or `POST /_admin/twins/devices` call to boot a coherent platform identity (firmware version, build, serial prefix, interfaces, and Fortinet enterprise `sysObjectID`):

| Profile | Product Family | Model | Default Version / Build | `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- |
| `fg-60f` | `fortigate` | FortiGate-60F | `7.4.3` / `2573` | `.1.3.6.1.4.1.12356.101.1.608` |
| `fg-100f` *(default)* | `fortigate` | FortiGate-100F | `7.4.4` / `2662` | `.1.3.6.1.4.1.12356.101.1.1006` |
| `fg-200f` | `fortigate` | FortiGate-200F | `7.2.7` / `1577` | `.1.3.6.1.4.1.12356.101.1.2007` |
| `fg-600f` | `fortigate` | FortiGate-600F | `7.2.8` / `1639` | `.1.3.6.1.4.1.12356.101.1.6006` |
| `fg-1800f` | `fortigate` | FortiGate-1800F | `7.4.3` / `2573` | `.1.3.6.1.4.1.12356.101.1.18004` |
| `fg-3000f` | `fortigate` | FortiGate-3000F | `7.0.14` / `0601` | `.1.3.6.1.4.1.12356.101.1.30006` |
| `fg-vm64` | `fortigate` | FortiGate-VM64 | `7.4.3` / `2573` | `.1.3.6.1.4.1.12356.101.1.10004` |
| `fg-vm64-aws` | `fortigate` | FortiGate-VM64-AWS | `7.2.7` / `1577` | `.1.3.6.1.4.1.12356.101.1.10004` |
| `fmg-vm64` | `fortimanager` | FortiManager-VM64 | `7.4.2` / `2422` | `.1.3.6.1.4.1.12356.103.1.10001` |
| `faz-vm64` | `fortianalyzer` | FortiAnalyzer-VM64 | `7.4.2` / `2422` | `.1.3.6.1.4.1.12356.104.1.10001` |
| `fwb-vm64` | `fortiweb` | FortiWeb-VM | `7.4.2` / `0575` | `.1.3.6.1.4.1.12356.107.1.10001` |
| `fsw-1048e` | `fortiswitch` | FortiSwitch-1048E | `7.4.2` / `0827` | `.1.3.6.1.4.1.12356.106.1.10481` |

## Scenario Configuration

```yaml
devices:
  - id: fg-edge01
    vendor: fortinet
    ip: 10.10.1.50
    hostname: fg-edge01.net.simverse
    config:
      profile: fg-100f
      version: "7.4.4"
      build: "2662"
      username: admin
      password: simverse
      community: public
      ssl_vpn:
        enabled: true
        port: 443
      tls:
        appliance_cert: true
```

### Configuration Fields (`config`)

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `fg-100f` | Built-in hardware or VM profile name |
| `product_family` | `string` | From profile | `fortigate`, `fortimanager`, `fortianalyzer`, `fortiweb`, or `fortiswitch` |
| `model` | `string` | From profile | Model string shown in `get system status` and SNMP |
| `version` | `string` | From profile | FortiOS firmware version (for example `"7.4.4"`) |
| `build` | `string` | From profile | Build number (for example `"2662"`) |
| `release_date` | `string` | From profile | Six-digit `YYMMDD` build date |
| `release_tag` | `string` | From profile | Release suffix such as `GA.F`, `GA.M`, or `GA` |
| `hostname` | `string` | Short hostname | CLI prompt and system hostname |
| `serial` | `string` | Deterministic | 16-character Fortinet serial number |
| `username` / `password` | `string` | `admin` / `simverse` | SSH and REST Basic Auth credentials |
| `community` | `string` | `public` | SNMPv1/v2c read community |
| `interfaces` | `list` | From profile | Override interfaces (`name`, `alias`, `ip_address`, `subnet_mask`, `admin_up`, `allowaccess`, `role`) |
| `firewall_policies` | `list` | 2 default rules | Baseline IPv4 firewall policies (FortiGate profiles) |
| `static_routes` | `list` | Default gateway | Static routing table entries |
| `ssl_vpn` | `object` | Profile default | `enabled`, `port`, `source_interface`, `default_portal` |
| `ssh` | `object` | `SSH-2.0-SSH` | `server_version`, optional `login_disclaimer` (`(Press 'a' to accept):`) |
| `services` | `object` | SSH/HTTPS/SNMP on | Toggle `ssh`, `https`, `http`, or `snmp` listeners |
| `tls.appliance_cert` | `bool` | `false` | Serve a self-signed Fortinet certificate (`O=Fortinet`, `OU=<Product>`) |

## Protocol Surfaces

### SSH CLI (`:22`)

The SSH server advertises `SSH-2.0-SSH`, respects RFC 4254 PTY terminal modes (including `ECHO`), supports interactive Tab completion and `?` context help, handles FortiOS `| grep [-i|-v] <pattern>` pipe filters, and prints single-stream CLI error diagnostics (`Unknown action 0` / `Command fail. Return code -61`) matching FortiOS. When `ssh.login_disclaimer` is configured, interactive sessions display the disclaimer banner with `(Press 'a' to accept):` and accept a single `'a'` keystroke without requiring Enter.

Supported operational and diagnostic commands:

- `get system status`, `get system performance status`, `get system interface [physical]`, `get system ha status`, `get system arp`, `get system admin`
- `get router info routing-table [all|static]`
- `show system global`, `show system interface`, `show firewall policy`, `show vpn ssl settings`, `show router static`, `show full-configuration`
- `diagnose hardware deviceinfo nic`, `diagnose sys top`

Stateful configuration blocks persist changes directly to SQLite:

```text
fg-edge01 # config firewall policy
fg-edge01 (policy) # edit 10
fg-edge01 (10) # set name "Block-C2"
fg-edge01 (10) # set action deny
fg-edge01 (10) # next
fg-edge01 (policy) # end
```

### HTTPS WebUI, SSL VPN Portal & REST API v2 (`:443`)

| Endpoint | Behavior |
| :--- | :--- |
| `GET /` | `302 Found` redirect to `/login` |
| `GET /login` | FortiOS administrative login page |
| `GET /remote/login` | FortiGate SSL VPN portal (returns `404` when SSL VPN is disabled) |
| `GET /robots.txt` | FortiOS 7.x JSON `404` status envelope on FortiGate profiles |
| `GET /api/v2/monitor/system/status` | System status JSON (`Authorization: Bearer <token>` or Basic Auth) |
| `GET /api/v2/cmdb/system/global` | Global system settings JSON |
| `GET /api/v2/cmdb/system/interface` | Configured interfaces JSON |
| `GET /api/v2/cmdb/firewall/policy` | Firewall policy table JSON |
| `GET /status` | Simverse twin diagnostics JSON |

Default REST Bearer token: `simverse-forti-api-token`.

### SNMPv1/v2c (`:161/udp`)

Responds to MIB-II system and interface tables alongside Fortinet enterprise OIDs:

- `1.3.6.1.2.1.1.1.0` (`sysDescr`): `<Model> v<Version>,build<Build>,<Date> (<Tag>)`
- `1.3.6.1.2.1.1.2.0` (`sysObjectID`): per-model Fortinet enterprise OID
- `1.3.6.1.4.1.12356.100.1.1.1.0` (`fnSysSerial`, `FORTINET-CORE-MIB`)
- `1.3.6.1.4.1.12356.101.4.1.1.0` (`fgSysVersion`, `FORTINET-FORTIGATE-MIB`)
- `1.3.6.1.4.1.12356.101.4.1.{3,4,8}.0` (`fgSysCpuUsage`, `fgSysMemUsage`, `fgSysSesCount`)
- `1.3.6.1.2.1.47.1.1.1.1.{2,10,11,13}.1` (`ENTITY-MIB` model, software rev, serial)

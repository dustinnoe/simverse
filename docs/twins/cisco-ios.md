# Cisco IOS Switch / Router Twin

<span class="sv-pill">Default Device: `sw01` &middot; `10.10.0.2` &middot; `sw01.net.simverse`</span>

The Cisco IOS twin combines an interactive **SSH CLI (`:22`)** with a live **SNMPv2c responder (`:161/udp`)**. Changes applied over SSH—such as shutting down an access switch port to isolate a compromised workstation—are immediately reflected in live SNMP MIB-II `ifAdminStatus` and `ifOperStatus` queries.

## Default Credentials

- **SSH**: `admin` / `simverse`
- **SNMPv2c Community**: `public`

## Mock SSH CLI (`:22`)

Supports both interactive sessions (`sw01>` / `sw01#` / `sw01(config)#` / `sw01(config-if)#`) and non-interactive `exec` command strings separated by semicolons:

```bash
# Isolate compromised workstation on GigabitEthernet1/0/2
ssh admin@10.10.0.2 "configure terminal; interface GigabitEthernet1/0/2; shutdown; end; show ip interface brief"
```

Supported commands:
- `enable`, `configure terminal` (`conf t`), `end`, `exit`, `write memory` (`wr`)
- `show version`, `show ip interface brief`, `show running-config`, `show access-lists`
- `interface <name>`, `shutdown`, `no shutdown`, `description <text>`
- `deny ...` / `permit ...` (appends to `SIMVERSE-ACL`)

## Live SNMPv2c Responder (`:161/udp`)

Supports `GetRequest` and `GetNextRequest` (OID walks) for standard MIB-II OIDs:

| OID | MIB Name | Live Source |
| :--- | :--- | :--- |
| `.1.3.6.1.2.1.1.1.0` | `sysDescr` | Cisco IOS model & version string |
| `.1.3.6.1.2.1.1.3.0` | `sysUpTime` | Process uptime in hundredths of a second |
| `.1.3.6.1.2.1.1.5.0` | `sysName` | Device short hostname (`sw01`) |
| `.1.3.6.1.2.1.2.1.0` | `ifNumber` | Count of configured interfaces |
| `.1.3.6.1.2.1.2.2.1.2.<idx>` | `ifDescr` | Interface name (`GigabitEthernet1/0/1`, etc.) |
| `.1.3.6.1.2.1.2.2.1.7.<idx>` | `ifAdminStatus` | `1` (up) or `2` (down) — live from persistent state |
| `.1.3.6.1.2.1.2.2.1.8.<idx>` | `ifOperStatus` | `1` (up) or `2` (down) — live from persistent state |

```bash
# Verify GigabitEthernet1/0/2 flipped to down(2) via SNMPv2c
snmpget -v2c -c public 10.10.0.2 .1.3.6.1.2.1.2.2.1.7.2
```

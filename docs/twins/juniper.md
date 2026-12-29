# Juniper Junos OS Twin (`juniper`)

<div class="sv-banner" markdown="1">
The Juniper twin (`internal/twins/devices/juniper`) simulates Juniper Networks Junos OS platforms—including **SRX** firewalls, **MX** routers, and **EX / QFX** Ethernet switches—across **SSH CLI** (`:22`), **HTTPS J-Web Management UI** (`:443`), and **SNMPv1/v2c** (`:161/udp`). All protocols share a single persistent SQLite state record.
</div>

<span class="sv-pill">Vendor aliases: `juniper`, `junos`, `srx`, `mx`, `ex`, `qfx`</span>

## Built-In Hardware & Virtual Profiles

| Profile | Family | Model | Default Junos Version | `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- |
| `srx300` *(default)* | `srx` | `srx300` (`SRX300`) | `22.4R3-S2.11` | `.1.3.6.1.4.1.2636.1.1.1.2.114` |
| `srx1500` | `srx` | `srx1500` (`SRX1500`) | `23.2R2-S1.3` | `.1.3.6.1.4.1.2636.1.1.1.2.112` |
| `vsrx3` | `srx` | `vsrx3` (`VSRX3`) | `22.4R3-S2.11` | `.1.3.6.1.4.1.2636.1.1.1.2.129` |
| `mx204` | `mx` | `mx204` (`MX204`) | `22.4R3-S1.6` | `.1.3.6.1.4.1.2636.1.1.1.2.138` |
| `mx480` | `mx` | `mx480` (`MX480`) | `21.4R3-S5.4` | `.1.3.6.1.4.1.2636.1.1.1.2.25` |
| `ex4300` | `ex` | `ex4300-48p` (`EX4300-48P`) | `21.4R3-S5.4` | `.1.3.6.1.4.1.2636.1.1.1.2.63` |
| `qfx5120` | `qfx` | `qfx5120-48y-8c` (`QFX5120-48Y-8C`) | `22.4R3-S1.6` | `.1.3.6.1.4.1.2636.1.1.1.4.82.22` |

## Scenario Configuration

```yaml
devices:
  - id: juniper-srx300
    vendor: juniper
    ip: 10.10.1.10
    hostname: juniper-srx300.net.simverse
    config:
      profile: srx300
      version: "22.4R3-S2.11"
      username: admin
      password: simverse
      community: public
      tls:
        appliance_cert: true
```

## Protocol Surfaces

- **SSH CLI (`:22`)**: Displays the standard `--- JUNOS <version> built <timestamp>` login banner, operational `user@host> ` prompt, and hierarchical `configure` / `edit` / `set` / `commit [and-quit]` mode persisted to SQLite. Supports `show version [detail]`, `show chassis hardware [extensive]`, `show chassis routing-engine`, `show chassis alarms`, `show system uptime`, `show interfaces [terse]`, `show route`, `show configuration [| display set]`, `show security zones/policies` (SRX), and Junos pipes (`| no-more`, `| display set`, `| match <regex>`, `| count`).
- **HTTPS J-Web (`:443`)**: Serves Juniper Web Device Manager login pages on `/` and `/login`, `/status` JSON diagnostics, static non-reflecting `404` on unknown paths, and optional self-signed Juniper appliance certificates (`O=Juniper Networks, Inc., OU=Junos`).
- **SNMPv1/v2c (`:161/udp`)**: Exposes MIB-II (`sysDescr`, `sysObjectID`, interfaces), `ENTITY-MIB`, and `JUNIPER-MIB` (`jnxBoxDescr` `.1.3.6.1.4.1.2636.3.1.2.0` and `jnxBoxSerialNo` `.1.3.6.1.4.1.2636.3.1.3.0`).

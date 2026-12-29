# Arista EOS Twin (`arista`)

<div class="sv-banner" markdown="1">
The Arista twin (`internal/twins/devices/arista`) simulates Arista Networks EOS data-center and campus switches—including **DCS-7050X3**, **DCS-7280R3**, **DCS-7060X**, **CCS-720XP**, **vEOS-lab**, and **cEOSLab**—across **SSH CLI or Bash shell** (`:22`), **HTTPS eAPI JSON-RPC** (`:443`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor aliases: `arista`, `arista_eos`, `eos`, `veos`, `ceos`</span>

## Built-In Hardware & Virtual Profiles

| Profile | Model | Default EOS Version | Default SSH Shell | `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- |
| `dcs-7050sx3-48yc8` *(default)* | `DCS-7050SX3-48YC8` | `4.31.2F` | `cli` | `.1.3.6.1.4.1.30065.1.3011.7050.3282.48` |
| `dcs-7280cr3-32p4` | `DCS-7280CR3-32P4` | `4.30.5M` | `cli` | `.1.3.6.1.4.1.30065.1.3011.7280.3282.32` |
| `dcs-7060cx-32s` | `DCS-7060CX-32S` | `4.29.4M` | `cli` | `.1.3.6.1.4.1.30065.1.3011.7060.3282.32` |
| `dcs-720xp-48y6` | `CCS-720XP-48Y6` | `4.31.1F` | `cli` | `.1.3.6.1.4.1.30065.1.3011.720.3282.48` |
| `veos-lab` | `vEOS-lab` | `4.31.2F` | `cli` | `.1.3.6.1.4.1.30065.1.3011.1` |
| `ceos-lab` | `cEOSLab` | `4.30.3M` | `bash` | `.1.3.6.1.4.1.30065.1.3011.2` |

## Scenario Configuration

```yaml
devices:
  - id: arista-leaf01
    vendor: arista
    ip: 10.10.1.20
    hostname: arista-leaf01.net.simverse
    config:
      profile: dcs-7050sx3-48yc8
      version: "4.31.2F"
      username: admin
      password: simverse
      community: public
      tls:
        appliance_cert: true
```

## Protocol Surfaces

- **SSH CLI & Bash Shell (`:22`)**:
  - `shell_mode: cli`: Privileged EOS CLI (`host#`) supporting `show version`, `show hostname`, `show running-config [all]`, `show interfaces`, `show ip interface brief`, `show ip route`, `show vlan`, `show inventory`, `show lldp neighbors`, stateful `configure terminal` (`hostname`, `interface`, `description`, `[no] shutdown`), `| include` / `| grep` pipes, and Tab/`?` help.
  - `shell_mode: bash`: EOS underlying Linux shell supporting `uname -a`, `cat /etc/Eos-release`, `cat /mnt/flash/startup-config`, `cat /etc/prefdl`, and `Cli -p 15 -c "<cmd>"`.
- **HTTPS eAPI (`:443`)**: Serves the eAPI Explorer landing page on `/` and authenticated JSON-RPC 2.0 command execution on `POST /command-api`, with static non-reflecting `404` on unknown paths.
- **SNMPv1/v2c (`:161/udp`)**: Responds to MIB-II (`sysDescr`, `sysObjectID` under `.1.3.6.1.4.1.30065`, interfaces) and `ENTITY-MIB`.

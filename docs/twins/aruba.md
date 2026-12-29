# HPE Aruba Twin (`aruba`)

<div class="sv-banner" markdown="1">
The HPE Aruba twin (`internal/twins/devices/aruba`) simulates four HPE Aruba operating system families—**ArubaOS-CX** switches, **ArubaOS-Switch** (ProCurve) switches, **ArubaOS** wireless controllers/Instant APs, and **ClearPass Policy Manager (CPPM)**—across **SSH CLI** (`:22`), **HTTPS Management WebUI** (`:443`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor aliases: `aruba`, `hpe_aruba`, `aruba_cx`, `arubaos`, `arubaos_cx`, `arubaos_switch`, `clearpass`, `cppm`</span>

## Built-In Hardware & Virtual Profiles

| Profile | Family | Model | Default Version | `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- |
| `cx-6300m` *(default)* | `aruba_cx` | `JL658A 6300M 24SR5 CL6 PoE 4SFP56 Swch` | `FL.10.13.1010` | `.1.3.6.1.4.1.47196.4.1.1.1.12` |
| `cx-8360` | `aruba_cx` | `JL700A 8360-32Y4C Swch` | `LL.10.12.1000` | `.1.3.6.1.4.1.47196.4.1.1.1.20` |
| `aos-s-2930f` | `aruba_switch` | `Aruba JL254A 2930F-48G-4SFP+ Switch` | `WC.16.11.0014` | `.1.3.6.1.4.1.11.2.3.7.11.181` |
| `aos-s-5406r` | `aruba_switch` | `Aruba J9850A 5406R zl2 Switch` | `KB.16.11.0014` | `.1.3.6.1.4.1.11.2.3.7.11.160` |
| `mc-7210` | `aruba_os` | `Aruba7210` | `8.10.0.9` | `.1.3.6.1.4.1.14823.1.1.32` |
| `iap-515` | `aruba_os` | `AP-515` | `8.10.0.9` | `.1.3.6.1.4.1.14823.1.2.111` |
| `cppm-c2000` | `aruba_cppm` | `ClearPass C2000` | `6.11.6.256414` | `.1.3.6.1.4.1.14823.1.6.1` |

## Scenario Configuration

```yaml
devices:
  - id: aruba-cx6300
    vendor: aruba
    ip: 10.10.1.26
    hostname: aruba-cx6300.net.simverse
    config:
      profile: cx-6300m
      username: admin
      password: simverse
      community: public
      tls:
        appliance_cert: true
```

## Protocol Surfaces

- **SSH CLI (`:22`)**:
  - **ArubaOS-CX**: `show system`, `show version`, `show running-config`, `show interface brief`, `show vlan`, `configure terminal`.
  - **ArubaOS-Switch**: `show aruba-central`, `show system`, `show inventory`, `show lldp info local-device`, `show version`, `show running-config`, optional `ssh.press_any_key: true` single-key post-login prompt.
  - **ArubaOS Wireless / IAP**: `show version`, `show summary`, `show activate`, `show running-config`.
  - **ClearPass Policy Manager**: Policy Manager CLI banner (`Policy Manager CLI v6.11.6` / `Hewlett Packard Enterprise`), `show version`, and `system update -l`.
- **HTTPS WebUI (`:443`)**: Family-specific login pages (including `/tips/tipsLogin.action` redirect on ClearPass), `/status` JSON diagnostics, static non-reflecting `404`, and optional HPE Aruba appliance TLS certificates.
- **SNMPv1/v2c (`:161/udp`)**: MIB-II (`sysDescr`, per-family HPE/Aruba `sysObjectID`, interfaces) and `ENTITY-MIB`.

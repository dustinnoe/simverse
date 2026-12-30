# Facility (Power & VoIP/UC) Device Twin (`facility`)

<div class="sv-banner" markdown="1">
The Facility device twin (`internal/twins/devices/facility`) simulates two common categories of enterprise infrastructure appliances across shared persistent state: **Data-Center Power** (APC Smart-UPS, Eaton 9PX UPS, Raritan PX3 Smart Rack PDU) and **VoIP / Unified Communications** (Asterisk/FreePBX PBX, Cisco CUCM, Polycom VVX 450 IP Phone).
</div>

<span class="sv-pill">Vendor: `facility`</span> <span class="sv-pill">Protocols: SIP, SNMPv1/v2c, SSH, HTTP, HTTPS</span>

## Supported Profiles

Select a hardware or software profile with `config.profile` (default: `apc_ups`). Each profile configures its default protocol listeners, vendor SNMP MIBs, SSH CLI command set, HTTP headers, and baseline outlets or SIP extensions.

| Profile | Aliases | Category | Model | Default Protocols | `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `apc_ups` *(default)* | `apc`, `smart-ups`, `ups` | Power (UPS) | APC Smart-UPS SRT 5000RMXLT (NMC3) | HTTP `:80`, HTTPS `:443`, SSH `:22`, SNMP `:161/udp` | `.1.3.6.1.4.1.318.1.3.27` |
| `eaton_ups` | `eaton`, `eaton-9px` | Power (UPS) | Eaton 9PX 6000i RT3U | HTTP `:80`, HTTPS `:443`, SSH `:22`, SNMP `:161/udp` | `.1.3.6.1.4.1.534.1` |
| `raritan_pdu` | `raritan`, `px3`, `pdu` | Power (PDU) | Raritan PX3-5493V Smart Rack PDU | HTTP `:80`, HTTPS `:443`, SSH `:22`, SNMP `:161/udp` | `.1.3.6.1.4.1.13742.6` |
| `asterisk_pbx` | `asterisk`, `freepbx`, `pbx` | VoIP / UC | Asterisk 20 / FreePBX 17 | SIP `:5060/udp` & `:5060/tcp`, HTTP `:80`, HTTPS `:443`, SSH `:22`, SNMP `:161/udp` | `.1.3.6.1.4.1.22736.1` |
| `cisco_cucm` | `cucm`, `callmanager` | VoIP / UC | Cisco Unified Communications Manager 14.0 | SIP `:5060/udp` & `:5060/tcp`, HTTP `:80`, HTTPS `:443`, SSH `:22`, SNMP `:161/udp` | `.1.3.6.1.4.1.9.1.1348` |
| `poly_phone` | `poly`, `polycom`, `vvx450` | VoIP / UC | Polycom VVX 450 Business IP Phone | SIP `:5060/udp`, HTTP `:80`, HTTPS `:443`, SNMP `:161/udp` | `.1.3.6.1.4.1.13885.9.1.450` |

## Protocols & Ports

| Protocol | Port / Transport | Active By Default | Purpose |
| :--- | :--- | :--- | :--- |
| **HTTP** | `:80/tcp` | All profiles | Vendor HTML status page and `/api/v1/*` JSON REST API |
| **HTTPS** | `:443/tcp` | All profiles | TLS-wrapped status page and `/api/v1/*` REST API (Simverse CA or optional self-signed appliance cert) |
| **SSH** | `:22/tcp` | All except `poly_phone` | Interactive and exec CLI for UPS/PDU outlet control or VoIP peer/channel inspection |
| **SNMPv1/v2c** | `:161/udp` | All profiles | MIB-II plus live RFC 1628 UPS-MIB, APC PowerNet, Eaton XUPS, Raritan PDU2, Asterisk, Cisco CCM, or Polycom OIDs |
| **SIP (UDP)** | `:5060/udp` | `asterisk_pbx`, `cisco_cucm`, `poly_phone` | RFC 3261 signaling (`OPTIONS`, `REGISTER`, `INVITE`, `ACK`, `BYE`, `CANCEL`) |
| **SIP (TCP)** | `:5060/tcp` | `asterisk_pbx`, `cisco_cucm` | Persistent RFC 3261 TCP signaling with `Content-Length` framing |

## Default Credentials

- **SSH & HTTP Basic Auth**: `admin` / `simverse` (HTTP endpoints accept direct lab requests by default unless `http_auth_required: true`, and reject invalid Basic Auth headers with `401 Unauthorized` plus an `auth` telemetry event)
- **SNMP Community**: `public`

## Minimal Scenario YAML

```yaml
devices:
  - id: ups01
    vendor: facility
    ip: 10.10.5.10
    hostname: ups01.net.simverse
    config:
      profile: apc_ups
      community: public

  - id: pdu01
    vendor: facility
    ip: 10.10.5.11
    hostname: pdu01.net.simverse
    config:
      profile: raritan_pdu

  - id: pbx01
    vendor: facility
    ip: 10.10.6.10
    hostname: pbx01.net.simverse
    config:
      profile: asterisk_pbx
```

## Configuration Options (`config`)

- **Identity & Auth**: `profile`, `hostname`, `manufacturer`, `model`, `firmware`, `agent_version`, `serial`, `username`, `password`, `http_auth_required`, `sip_server`, `community`.
- **Power State (`power`)**: `battery_status`, `battery_capacity`, `battery_runtime_mins`, `battery_voltage_dc`, `battery_temp_c`, `seconds_on_battery`, `input_line_voltage`, `input_frequency_hz`, `output_voltage`, `output_frequency_hz`, `output_load_pct`, `output_status`, `output_status_text`, `rated_va`, `rated_watts`, `alarms_present`.
- **Outlets (`outlets[]`)**: `id`, `name`, `state` (`on` | `off`), `nominal_watts`, `nominal_amps`, `volts`. Switching an outlet off zeroes its live watts and amperage and recalculates aggregate load across HTTP, SSH, and SNMP.
- **VoIP State**: `extensions[]` (`extension`, `display_name`, `status`, `registered`, `contact`, `user_agent`, `expires`), `calls[]` (`call_id`, `caller`, `callee`, `state`).
- **Listener & Fingerprint Overrides**:
  - `services`: `{ ssh, http, https, snmp, sip_udp, sip_tcp }` booleans.
  - `snmp`: `{ community, sys_descr, sys_object_id, sys_location, sys_contact }`.
  - `ssh`: `{ server_version }`.
  - `tls`: `{ appliance_cert }` (serves a vendor-labeled self-signed certificate when `true`).

## Protocol Examples

### HTTP / HTTPS REST API (`:80`, `:443`)

| Method & Path | Behavior |
| :--- | :--- |
| `GET /` | Vendor HTML status dashboard with live power or VoIP tables |
| `GET /api/v1/status` | Full JSON summary of identity, power metrics, or VoIP registration/call counters |
| `GET /api/v1/outlets` | Lists all switched outlets plus aggregate watts, amps, and load percentage |
| `POST /api/v1/outlets/{id}/{action}` | Executes `on`, `off`, or `reboot` (`cycle`), persists state, and emits a `facility` telemetry event |
| `GET /api/v1/extensions` | Lists configured and dynamically registered SIP extensions |
| `GET /api/v1/calls` | Lists active and historical SIP call dialogs |

```bash
# Inspect live UPS telemetry
curl -s http://10.10.5.10/api/v1/status | jq .

# Power off Outlet 1 on a Raritan Smart PDU
curl -s -X POST http://10.10.5.11/api/v1/outlets/1/off | jq .

# List active SIP extensions on Asterisk PBX
curl -s http://10.10.6.10/api/v1/extensions | jq .
```

### SSH CLI (`:22`)

Power profiles (`apc_ups`, `eaton_ups`, `raritan_pdu`) expose `status`, `upsabout`, `olstatus`, `olon <n>`, `oloff <n>`, and `olreboot <n>`:

```bash
ssh admin@10.10.5.10 "status"
ssh admin@10.10.5.10 "olstatus"
ssh admin@10.10.5.11 "olreboot 3"
```

VoIP profiles (`asterisk_pbx`, `cisco_cucm`) expose `core show version`, `sip show peers`, `pjsip show endpoints`, `core show channels`, and `sip show registry` (including the `asterisk -rx "<cmd>"` wrapper):

```bash
ssh admin@10.10.6.10 "sip show peers"
ssh admin@10.10.6.10 'asterisk -rx "pjsip show endpoints"'
ssh admin@10.10.6.10 "core show channels"
```

### SNMPv1/v2c (`:161/udp`)

All power profiles expose RFC 1628 UPS-MIB (`1.3.6.1.2.1.33.1.*`) alongside vendor enterprise OIDs reflecting live persisted outlet and battery state:

| Profile | Enterprise MIB Prefix | Key Live OIDs |
| :--- | :--- | :--- |
| `apc_ups` | `1.3.6.1.4.1.318.1.1.1.*` | `1.1.1.0` (`upsBasicIdentModel`), `2.2.1.0` (`upsAdvBatteryCapacity`), `2.2.3.0` (`upsAdvBatteryRunTimeRemaining`), `3.2.1.0` (`upsAdvInputLineVoltage`), `4.1.1.0` (`upsBasicOutputStatus`), `4.2.3.0` (`upsAdvOutputLoad`) |
| `eaton_ups` | `1.3.6.1.4.1.534.1.*` | `1.2.0` (`xupsIdentModel`), `2.1.0` (`xupsBatTimeRemaining`), `2.4.0` (`xupsBatCapacity`), `4.1.0` (`xupsOutputLoad`) |
| `raritan_pdu` | `1.3.6.1.4.1.13742.6.*` | `3.2.1.1.3.1` (`pduModel`), `4.1.2.1.3.1.<id>` (`outletSwitchingState`: `7`=on, `8`=off), `5.4.3.1.4.1.<id>.5` (outlet watts) |
| `asterisk_pbx` | `1.3.6.1.4.1.22736.1.*` | `1.1.0` (`astVersionString`), `5.1.0` (active channels), `5.5.0` (registered SIP peers) |
| `cisco_cucm` | `1.3.6.1.4.1.9.9.156.1.*` | `5.5.0` (`ccmRegisteredPhones`), `5.7.0` (`ccmActiveCalls`) |
| `poly_phone` | `1.3.6.1.4.1.13885.9.1.*` | `1.0` (model), `2.0` (firmware), `3.0` (registered lines), `4.0` (active calls) |

```bash
# Query APC PowerNet battery capacity and live output load
snmpget -v2c -c public 10.10.5.10 \
  1.3.6.1.4.1.318.1.1.1.1.1.1.0 \
  1.3.6.1.4.1.318.1.1.1.2.2.1.0 \
  1.3.6.1.4.1.318.1.1.1.4.2.3.0
```

### SIP (`:5060/udp` & `:5060/tcp`)

Send RFC 3261 `OPTIONS`, `REGISTER`, `INVITE`, `ACK`, `BYE`, or `CANCEL` messages over UDP or TCP. Registrations and active calls persist in the SQLite store and immediately appear in HTTP `/api/v1/extensions`, `/api/v1/calls`, SSH CLI output, SNMP counters, and the Simverse telemetry bus.

```bash
# Probe SIP methods via OPTIONS over UDP
printf 'OPTIONS sip:10.10.6.10:5060 SIP/2.0\r\nVia: SIP/2.0/UDP 10.10.0.50:5060;branch=z9hG4bK1\r\nFrom: <sip:probe@10.10.0.50>;tag=1\r\nTo: <sip:10.10.6.10>\r\nCall-ID: probe-1@10.10.0.50\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n' \
  | nc -u -w1 10.10.6.10 5060
```

!!! info "Telemetry Events"
    Mutations and security-relevant events publish structured records to the Simverse telemetry bus: outlet power transitions (`category: "facility"`), SIP registrations and call lifecycle transitions (`category: "voip"`), and SSH, HTTP, or SNMP authentication failures (`category: "auth"`).

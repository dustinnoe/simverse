# OT / ICS PLC & SCADA HMI Twin (`ics`)

<div class="sv-banner" markdown="1">
The ICS twin (`internal/twins/devices/ics`) emulates industrial Programmable Logic Controllers (PLCs) and SCADA HMI stations—supporting **Siemens SIMATIC S7-1500**, **Rockwell Automation ControlLogix 5580**, **Schneider Electric Modicon M580**, and a **SCADA HMI / Historian**—across real **Modbus TCP** (`:502`), **Siemens S7comm** (`:102`), **OPC-UA Binary** (`:4840`), **EtherNet/IP** (`:44818`), **HTTP/HTTPS HMI & REST API** (`:80`, `:443`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `ics`</span>
<span class="sv-pill">Default Profile: `siemens_s7_1500`</span>
<span class="sv-pill">Telemetry Category: `ics`</span>

## Built-In OT / ICS Profiles

Select a hardware or SCADA profile with `config.profile`. Each profile automatically enables the protocol ports, vendor identifiers, SNMP `sysObjectID`, and device metadata that match the real industrial platform.

| Profile | Emulated Platform | Order / Catalog No. | Firmware | Default Ports | SNMP `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `siemens_s7_1500` *(default)* | Siemens SIMATIC S7-1516-3 PN/DP | `6ES7 516-3AN02-0AB0` | `V3.0.3` | `502/tcp`, `102/tcp`, `4840/tcp`, `80/tcp`, `443/tcp`, `161/udp` | `.1.3.6.1.4.1.4329.6.3.2.1.1.2` |
| `rockwell_controllogix` | Allen-Bradley ControlLogix 5580 | `1756-L83E/B` | `35.011` | `502/tcp`, `44818/tcp`, `4840/tcp`, `80/tcp`, `443/tcp`, `161/udp` | `.1.3.6.1.4.1.95.1.1756.83` |
| `schneider_modicon` | Schneider Electric Modicon M580 ePAC | `BME P58 4040` | `V4.10` | `502/tcp`, `80/tcp`, `443/tcp`, `161/udp` | `.1.3.6.1.4.1.3833.1.7.255.1` |
| `scada_hmi` | SCADA HMI / Historian Station | `SV-HMI-500` | `8.1.36` | `502/tcp`, `4840/tcp`, `80/tcp`, `443/tcp`, `161/udp` | `.1.3.6.1.4.1.8072.3.2.10` |

## Protocols & Ports

| Protocol | Port | Transport | Supported Operations |
| :--- | :--- | :--- | :--- |
| **Modbus TCP** | `502` | TCP | MBAP framing, stateful Unit ID, Coils, Discrete Inputs, Holding Registers, Input Registers; FC `0x01`, `0x02`, `0x03`, `0x04`, `0x05`, `0x06`, `0x0F`, `0x10`, `0x2B`/MEI `0x0E` (Read Device Identification), and standard Modbus exception responses (`fc \| 0x80`). |
| **Siemens S7comm** | `102` | TCP | ISO-on-TCP TPKT (`0x03 0x00`), COTP Connection Request (`0xE0`) → Confirm (`0xD0`), S7comm Setup Communication (`0x32 0x01` → `0x32 0x03` Ack-Data), Read SZL (`0x0011` Module ID, `0x001C` Component ID), and PLC Stop (`0x29`). |
| **OPC-UA Binary** | `4840` | TCP | UACP `HEL` → `ACK` with negotiated buffer sizes, `OPN` → `OpenSecureChannelResponse`, `CLO` clean close, and `ERR` on malformed frames. |
| **EtherNet/IP** | `44818` | TCP | ODVA encapsulation `ListIdentity` (`0x0063`) returning CIP Identity Item (`0x000C`), `ListServices` (`0x0004`), `RegisterSession` (`0x0065`), and `UnregisterSession` (`0x0066`). |
| **HTTP / HTTPS HMI** | `80`, `443` | HTTP / TLS | HTML status dashboard (`/`) and JSON API (`/api/v1/status`, `/api/v1/mode`, `/api/v1/coils`, `/api/v1/registers`). |
| **SNMPv1/v2c** | `161` | UDP | MIB-II System & Interface tables plus `ENTITY-MIB` (`1.3.6.1.2.1.47.1.1.1.1.*`). |

All protocol surfaces share the same persisted process image: writing a coil or holding register over Modbus TCP immediately updates `/api/v1/coils`, `/api/v1/registers`, and the HTML HMI dashboard, and persists across restarts in SQLite.

## Minimal Scenario Configuration

```yaml
devices:
  - id: plc01
    vendor: ics
    ip: 10.10.2.10
    hostname: plc01.ot.simverse
    config:
      profile: siemens_s7_1500
      plant_id: WaterTreatment-Line1
      mode: RUN
      unit_id: 1
      community: public
      coils:
        0: true
        1: true
        2: false
      holding_registers:
        0: 1450
        1: 650
```

## Configuration Options (`config`)

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | string | `siemens_s7_1500` | Built-in profile: `siemens_s7_1500`, `rockwell_controllogix`, `schneider_modicon`, or `scada_hmi`. |
| `hostname` | string | Device short name | Reported in S7comm SZL `0x001C`, SNMP `sysName`, and the HMI dashboard. |
| `model` / `order_number` / `firmware` / `serial` | string | Profile defaults | Overrides hardware identity fields across Modbus MEI, S7comm SZL, EtherNet/IP, SNMP, and HTTP. |
| `plant_id` | string | Profile default | Plant identifier reported in S7comm SZL `0x001C` and `/api/v1/status`. |
| `mode` | string | `RUN` | Initial PLC CPU mode: `RUN`, `STOP`, or `PROGRAM`. |
| `unit_id` | uint8 | `1` | Configured Modbus TCP Unit Identifier. |
| `strict_unit_id` | bool | `false` | When `true`, Modbus requests with a Unit ID other than `0`, `255`, or `unit_id` return exception `0x0B`. |
| `address_space_size` | int | `1024` | Number of addressable coils/registers (`0..N-1`); accesses beyond this return Modbus exception `0x02`. |
| `coils` / `discrete_inputs` | map[int]bool | Seeded process defaults | Initial boolean values for Modbus coils and discrete inputs. |
| `holding_registers` / `input_registers` | map[int]uint16 | Seeded process defaults | Initial 16-bit register values for Modbus holding and input registers. |
| `community` | string | `public` | Shorthand for `snmp.community`. |
| `services` | object | Profile defaults | Optional boolean overrides for `modbus`, `s7comm`, `opcua`, `ethernetip`, `http`, `https`, and `snmp`. |
| `snmp` | object | Profile defaults | Fine-grained overrides for `enabled`, `community`, `sys_descr`, `sys_object_id`, `sys_location`, and `sys_contact`. |
| `tls.appliance_cert` | bool | `false` | When `true`, serves a vendor-branded self-signed certificate on `:443` instead of the Simverse Root CA. |

## Telemetry & Persistence

The ICS twin persists mutable state (PLC mode, coils, holding registers, and configuration) in Simverse's SQLite store under `device:<id>` and supports deterministic `Seed` and `Reset` operations for snapshot rollback.

Significant OT mutations emit `TelemetryEvent` records on the shared `TelemetryBus` (viewable via `GET /_admin/events?category=ics`):

- **Modbus TCP writes** (FC `0x05`, `0x06`, `0x0F`, `0x10`): `category: "ics"`, `severity: "warn"`, `protocol: "modbus"` with address, quantity, and previous/new values.
- **S7comm PLC Stop** (`0x29`): `category: "ics"`, `severity: "warn"`, `protocol: "s7comm"`.
- **HTTP/HTTPS API mutations** (`/api/v1/mode`, `/api/v1/coils`, `/api/v1/registers`): `category: "ics"`, `severity: "warn"`, `protocol: "http"`.

## Example Protocol Commands & API Calls

### Query HMI Status and Change PLC Mode

```bash
# Inspect PLC identity and active protocols
curl http://10.10.2.10/api/v1/status

# Switch CPU mode from RUN to PROGRAM
curl -X POST http://10.10.2.10/api/v1/mode \
  -H "Content-Type: application/json" \
  -d '{"mode":"PROGRAM"}'

# Read and update holding registers via REST API
curl http://10.10.2.10/api/v1/registers
curl -X POST http://10.10.2.10/api/v1/registers \
  -H "Content-Type: application/json" \
  -d '{"address":0,"value":1800}'
```

### Read & Write Coils/Registers over Modbus TCP (`:502`)

```bash
# Read holding registers 0..3 with mbpoll
mbpoll -m tcp -a 1 -r 1 -c 4 -t 4 10.10.2.10

# Write holding register 0 (speed setpoint) to 1600
mbpoll -m tcp -a 1 -r 1 -t 4 10.10.2.10 1600

# Discover vendor, product code, and revision via FC 0x2B / MEI 0x0E
nmap -p 502 --script modbus-discover 10.10.2.10
```

### Fingerprint Siemens S7comm (`:102`) or Rockwell EtherNet/IP (`:44818`)

```bash
# Query Siemens S7-1500 SZL CPU metadata
nmap -p 102 --script s7-info 10.10.2.10

# Query Allen-Bradley ControlLogix CIP identity
nmap -p 44818 --script enip-info 10.10.2.40
```

### Poll SNMPv2c Identity (`:161/udp`)

```bash
snmpwalk -v2c -c public 10.10.2.10 1.3.6.1.2.1.1
```

## Related Documentation

- [Device Twins Index](index.md)
- [Custom Twin Authoring](custom-twins.md)

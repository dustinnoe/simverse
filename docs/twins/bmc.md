# Bare-Metal BMC Twin (`bmc`)

<div class="sv-banner" markdown="1">
The Bare-Metal Out-of-Band Management (BMC) twin (`internal/twins/devices/bmc`) simulates enterprise server management controllers—**Dell iDRAC9**, **HPE iLO 6**, **Supermicro AST2600 BMC**, and **Lenovo XClarity Controller (XCC)**—across **DMTF Redfish REST API** (`:443/https` and `:80/http`), **IPMI v2.0 / RMCP** (`:623/udp`), **vendor-flavored SSH CLI** (`:22/tcp`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `bmc`</span>
<span class="sv-pill">Protocols: Redfish (`:443`, `:80`) &middot; IPMI/RMCP (`:623/udp`) &middot; SSH (`:22`) &middot; SNMP (`:161/udp`)</span>

All four management interfaces share the same persistent device state (`device:<id>` in Simverse's SQLite or PostgreSQL store). Powering off a host over SSH (`racadm serveraction powerdown`) immediately changes `PowerState` to `Off` in Redfish, lowers chassis power/fan telemetry readings, appends a System Event Log (SEL) record, and emits a live `TelemetryEvent` on the Simverse `TelemetryBus`.

## Protocols and Ports

| Protocol | Transport & Port | Implementation Surface |
| :--- | :--- | :--- |
| **DMTF Redfish HTTPS** | `tcp/443` | Standard device HTTPS listener (`HandleHTTP`), optional vendor self-signed TLS cert |
| **DMTF Redfish HTTP** | `tcp/80` | `CustomPortsTwin` (`http:80`), delegates to the same Redfish REST router |
| **IPMI v2.0 / RMCP** | `udp/623` | `CustomPortsTwin` (`ipmi:623`), ASF Presence Ping/Pong and IPMI v1.5 `GetChannelAuthenticationCapabilities` |
| **BMC SSH CLI** | `tcp/22` | Interactive and exec SSH (`racadm`, SMASH-CLP `show /system1`, `power`, `version`) |
| **SNMPv1/v2c** | `udp/161` | MIB-II, `ENTITY-MIB`, and vendor BMC firmware/health/power OIDs |

## Built-In Hardware Profiles

Select a server platform with `config.profile`. If omitted, the twin defaults to `dell_idrac9`.

| Profile | Platform & BMC | Default Firmware | System / Manager IDs | Default Credentials | IANA Enterprise ID | SNMP `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `dell_idrac9` *(default)* | Dell PowerEdge R760 / iDRAC9 | `7.10.50.00` | `System.Embedded.1` / `iDRAC.Embedded.1` | `root` / `calvin` | `674` | `.1.3.6.1.4.1.674.10892.5` |
| `hpe_ilo6` | HPE ProLiant DL380 Gen11 / iLO 6 | `1.58` | `1` / `1` | `Administrator` / `simverse` | `232` | `.1.3.6.1.4.1.232.9.4.11` |
| `supermicro_bmc` | Supermicro SYS-221H-TNR / AST2600 BMC | `01.02.18` | `1` / `1` | `ADMIN` / `ADMIN` | `10876` | `.1.3.6.1.4.1.10876.101.1` |
| `lenovo_xcc` | Lenovo ThinkSystem SR650 V3 / XClarity Controller | `3.20` | `1` / `1` | `USERID` / `simverse` | `19046` | `.1.3.6.1.4.1.19046.11.1` |

!!! tip "Profile Aliases"
    Shorthand aliases (`dell`, `idrac9`, `hpe`, `ilo6`, `supermicro`, `ast2600`, `lenovo`, `xcc`) resolve to their canonical profile automatically.

## Minimal Scenario Configuration

```yaml
devices:
  - id: bmc01
    vendor: bmc
    ip: 10.10.2.50
    hostname: bmc01.net.simverse
    config:
      profile: dell_idrac9
```

### Full Configuration Reference

```yaml
devices:
  - id: bmc01
    vendor: bmc
    ip: 10.10.2.50
    hostname: bmc01.net.simverse
    config:
      profile: hpe_ilo6              # dell_idrac9 | hpe_ilo6 | supermicro_bmc | lenovo_xcc
      hostname: dl380-node01         # HostName reported in Redfish, SSH, and SNMP sysName
      model: ProLiant DL380 Gen11    # Override model name
      firmware_version: "1.58"       # Override BMC firmware version
      bios_version: "U54 v2.14"      # Override system BIOS version
      serial_number: MXQ41200AB      # Override chassis/system serial
      asset_tag: RACK04-U12          # Asset tag in Redfish System & Chassis
      power_state: "On"              # Initial power state: On | Off
      health: "OK"                   # OK | Warning | Critical
      username: Administrator        # Override primary admin username
      password: simverse             # Override primary admin password
      community: public              # Shorthand for snmp.community
      boot:
        enabled: Disabled            # Disabled | Once | Continuous
        target: None                 # None | Pxe | Hdd | Cd | BiosSetup | Usb | UefiTarget
        mode: UEFI                   # UEFI | Legacy
      services:
        https: true                  # TCP 443
        http: true                   # TCP 80
        ssh: true                    # TCP 22
        snmp: true                   # UDP 161
        ipmi: true                   # UDP 623
      snmp:
        community: public
        sys_location: "DC1 Rack 04"
        sys_contact: "infra-ops@simverse.local"
      tls:
        appliance_cert: true         # Serve vendor self-signed cert instead of Simverse CA
```

## DMTF Redfish REST API (`:443/https` & `:80/http`)

All responses include `OData-Version: 4.0` and `Content-Type: application/json; charset=utf-8`. Every endpoint under `/redfish/v1/` other than ServiceRoot (`GET /redfish/v1`) and session creation (`POST /redfish/v1/SessionService/Sessions`) requires either a valid `X-Auth-Token` session header or HTTP Basic Auth.

### Supported Endpoints

| Method & Path | Auth Required | Behavior |
| :--- | :--- | :--- |
| `GET /redfish/v1` | No | DMTF ServiceRoot advertising Systems, Chassis, Managers, SessionService, AccountService, UpdateService |
| `POST /redfish/v1/SessionService/Sessions` | No | Authenticates `UserName`/`Password`, returns `201 Created` with `X-Auth-Token` and `Location` |
| `GET /redfish/v1/SessionService/Sessions` | Yes | Lists active Redfish sessions |
| `DELETE /redfish/v1/SessionService/Sessions/{sid}` | Yes | Terminates and removes a session |
| `GET /redfish/v1/Systems` | Yes | ComputerSystemCollection pointing to the profile's system ID |
| `GET /redfish/v1/Systems/{id}` | Yes | Returns `PowerState`, `Model`, `SerialNumber`, `BiosVersion`, `ProcessorSummary`, `MemorySummary`, `Boot`, and reset actions |
| `PATCH /redfish/v1/Systems/{id}` | Yes | Updates `Boot` overrides (`BootSourceOverrideEnabled`, `BootSourceOverrideTarget`, `BootSourceOverrideMode`), `IndicatorLED`, `HostName`, `AssetTag` |
| `POST /redfish/v1/Systems/{id}/Actions/ComputerSystem.Reset` | Yes | Executes `On`, `ForceOff`, `GracefulShutdown`, `ForceRestart`, `GracefulRestart`, or `PowerCycle`; persists `PowerState`, appends SEL entry, emits `TelemetryEvent` |
| `GET /redfish/v1/Chassis`, `GET /redfish/v1/Chassis/{id}` | Yes | Chassis inventory and links to Thermal and Power resources |
| `GET /redfish/v1/Chassis/{id}/Thermal` | Yes | Inlet/exhaust/CPU temperature sensors and fan RPMs (drop to standby/0 RPM when host is `Off`) |
| `GET /redfish/v1/Chassis/{id}/Power` | Yes | Consumed watts, PSU1/PSU2 output, and voltage rails (drop to standby draw when host is `Off`) |
| `GET /redfish/v1/Managers`, `GET /redfish/v1/Managers/{id}` | Yes | BMC metadata, firmware version, SSH shell status, and LogServices link |
| `GET /redfish/v1/Managers/{id}/LogServices/Sel/Entries` | Yes | Returns persisted System Event Log (SEL) entries |
| `POST /redfish/v1/Managers/{id}/LogServices/Sel/Actions/LogService.ClearLog` | Yes | Clears all SEL entries and emits a `security` warning telemetry event |
| `GET` / `POST` / `PATCH` / `DELETE /redfish/v1/AccountService/Accounts[/{aid}]` | Yes | Lists, creates, updates, and deletes local BMC user accounts (immediately valid for Redfish and SSH) |
| `GET /redfish/v1/UpdateService/FirmwareInventory[/{fid}]` | Yes | Lists and inspects firmware versions (`BMC`, `BIOS`, `NIC.1`, `RAID.1`) |
| `GET /status` | No | Simverse JSON diagnostic summary |

### Example Redfish API Calls

```bash
# 1. Inspect ServiceRoot (unauthenticated)
curl --cacert simverse-ca.pem https://bmc01.net.simverse/redfish/v1

# 2. Create a Redfish session and capture X-Auth-Token
curl --cacert simverse-ca.pem -i -X POST \
  https://bmc01.net.simverse/redfish/v1/SessionService/Sessions \
  -H "Content-Type: application/json" \
  -d '{"UserName":"root","Password":"calvin"}'

# 3. Configure one-time PXE boot override
curl --cacert simverse-ca.pem -X PATCH \
  https://bmc01.net.simverse/redfish/v1/Systems/System.Embedded.1 \
  -H "X-Auth-Token: <token>" \
  -H "Content-Type: application/json" \
  -d '{"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"Pxe","BootSourceOverrideMode":"UEFI"}}'

# 4. Power cycle the host system
curl --cacert simverse-ca.pem -X POST \
  https://bmc01.net.simverse/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset \
  -H "X-Auth-Token: <token>" \
  -H "Content-Type: application/json" \
  -d '{"ResetType":"PowerCycle"}'

# 5. Create a dedicated automation account
curl --cacert simverse-ca.pem -X POST \
  https://bmc01.net.simverse/redfish/v1/AccountService/Accounts \
  -H "X-Auth-Token: <token>" \
  -H "Content-Type: application/json" \
  -d '{"UserName":"ansible","Password":"ChangeMe123!","RoleId":"Operator"}'

# 6. Inspect System Event Log entries
curl --cacert simverse-ca.pem \
  -H "X-Auth-Token: <token>" \
  https://bmc01.net.simverse/redfish/v1/Managers/iDRAC.Embedded.1/LogServices/Sel/Entries
```

## IPMI v2.0 / RMCP (`:623/udp`)

UDP port `623` implements pre-session RMCP discovery and IPMI v1.5 capability negotiation for tools such as `ipmitool` and `nmap --script ipmi-version`:

- **RMCP ASF Presence Ping (`0x06 0x00 0xff 0x06 ... 0x80`)**: Responds with a 28-byte ASF Presence Pong (`0x40`) echoing the caller's message tag, advertising the active profile's IANA enterprise ID, and setting bit 7 (`0x80`) of Supported Entities to signal IPMI support.
- **IPMI v1.5 `GetChannelAuthenticationCapabilities` (`NetFn=0x06`, `Cmd=0x38`)**: Responds with a checksummed 30-byte IPMI LAN reply advertising IPMI v2.0 + v1.5 support, MD5 and Straight Password authentication, non-null username enforcement, and the profile's 3-byte little-endian vendor enterprise ID.

```bash
# Discover BMC capabilities with nmap
nmap -sU -p 623 --script ipmi-version 10.10.2.50
```

## SSH CLI (`:22/tcp`)

Connect with any standard SSH client using a local BMC account. The SSH server presents a profile-specific server banner and prompt (`racadm>>` for Dell iDRAC9, `</>hpiLO-> ` for HPE iLO 6, `-> ` for Supermicro, `system> ` for Lenovo XCC).

```bash
ssh root@10.10.2.50 "racadm getsysinfo"
ssh root@10.10.2.50 "racadm serveraction powerstatus"
ssh root@10.10.2.50 "racadm serveraction powercycle"
ssh root@10.10.2.50 "show /system1"
```

Supported commands:

- `racadm getsysinfo` — Displays RAC/BMC network details, firmware version, BIOS version, serial number, and power status.
- `racadm serveraction powerstatus|powerup|powerdown|powercycle|hardreset|graceshutdown` — Reads or mutates persistent host power state.
- `racadm getsel` / `racadm clrsel` — Views or clears the System Event Log.
- `show /system1` — SMASH-CLP system properties view.
- `power [status|on|off|cycle|reset]` and `start /system1` / `stop /system1` / `reset /system1` — Vendor-neutral power controls.
- `version`, `help`, `exit`.

## SNMP (`:161/udp`)

The BMC twin responds to SNMPv1 and SNMPv2c `GetRequest`, `GetNextRequest`, and `GetBulkRequest` queries matching the configured community string (default `public`).

| OID | Description |
| :--- | :--- |
| `1.3.6.1.2.1.1.{1..7}.0` | MIB-II System group (`sysDescr`, profile `sysObjectID`, `sysUpTime`, `sysContact`, `sysName`, `sysLocation`, `sysServices`) |
| `1.3.6.1.2.1.47.1.1.1.1.{2,9,10,11,12}.1` | `ENTITY-MIB` model, BMC firmware, BIOS version, serial number, and manufacturer |
| `1.3.6.1.4.1.674.10892.5.*` | Dell `IDRAC-MIB-SMIv2` (BMC name, firmware, service tag, model, global health, power state, inlet temp) |
| `1.3.6.1.4.1.232.*` | HPE `CPQSM2-MIB` / `CPQHLTH-MIB` (iLO model, firmware, serial, product name, health condition, ambient temp) |
| `1.3.6.1.4.1.10876.101.1.1.*` | Supermicro BMC health, firmware, model, serial, power state, and temperature OIDs |
| `1.3.6.1.4.1.19046.11.1.1.*` | Lenovo XCC firmware, model, serial, health status, power state, and temperature OIDs |

```bash
snmpwalk -v2c -c public 10.10.2.50 1.3.6.1.2.1.1
snmpget -v2c -c public 10.10.2.50 1.3.6.1.4.1.674.10892.5.1.1.8.0
```

## Telemetry Events

When attached to the Simverse `TelemetryBus`, the BMC twin publishes structured `TelemetryEvent` records for:

- **Power transitions (`audit`)**: Redfish `ComputerSystem.Reset` and SSH `racadm serveraction` / `power` commands, including `reset_type`, `previous_power_state`, `power_state`, `actor`, and `sel_entry_id`.
- **Configuration & account changes (`audit`)**: Boot override PATCHes and BMC account create/update/delete operations.
- **Security actions (`security`)**: System Event Log (`LogService.ClearLog` / `racadm clrsel`) clearing.
- **Authentication events (`auth`)**: Redfish session creation/deletion, SSH logins, and failed Redfish or SSH authentication attempts.

See the [Twin Directory](index.md) for other infrastructure and SaaS twins.

# Network Printer & Multifunction Copier Twin (`printer`)

<div class="sv-banner" markdown="1">
The Printer twin (`internal/twins/devices/printer`) simulates enterprise network printers and multifunction copiers (MFPs)—including **HP LaserJet Enterprise**, **Canon imageRUNNER ADVANCE**, **Ricoh IM**, and **Xerox AltaLink**—across **HP JetDirect / AppSocket (`:9100/tcp`)**, **IPP RFC 8010/8011 (`:631/http`)**, **SNMPv1/v2c Printer-MIB (`:161/udp`)**, and an **Embedded Web Server (`:80/http`, `:443/https`)**.
</div>

<span class="sv-pill">Vendor: `printer`</span>
<span class="sv-pill">Protocols: JetDirect `:9100` &middot; IPP `:631` &middot; SNMP `:161/udp` &middot; EWS `:80` / `:443`</span>

All four protocol surfaces share one SQLite-backed state repository (`device:<id>`). Changing the console LCD banner with `@PJL RDYMSG` over JetDirect immediately updates SNMP `prtConsoleDisplayBufferText`, IPP `printer-state-message`, and the Embedded Web Server. Likewise, submitting a print job over JetDirect or IPP increments the persisted page counter, decrements toner supplies, appears in IPP `Get-Jobs` and EWS `/api/v1/jobs`, and emits live events onto the Simverse telemetry bus.

## Protocol Surfaces & Ports

| Protocol | Port | Transport | Capabilities |
| :--- | :--- | :--- | :--- |
| **HP JetDirect / AppSocket** | `9100` | TCP (`CustomPortsTwin`) | PJL commands (`INFO ID`, `INFO STATUS`, `INFO PAGECOUNT`, `INFO CONFIG`, `INFO VARIABLES`, `INFO MEMORY`, `RDYMSG`, `OPMSG`, `STMSG`, `JOB`, `SET`, `ENTER LANGUAGE`, `EOJ`, `ECHO`) and raw print payload capture |
| **Internet Printing Protocol (IPP)** | `631` | HTTP (`CustomPortsTwin`) | Binary RFC 8010 `application/ipp` (IPP `1.1` and `2.0`) supporting `Get-Printer-Attributes` (`0x000B`), `Print-Job` (`0x0002`), `Get-Jobs` (`0x000A`), `Cancel-Job` (`0x0008`), `Get-Job-Attributes` (`0x0009`), and `Validate-Job` (`0x0004`) |
| **SNMPv1 / SNMPv2c** | `161` | UDP (`DeviceTwin`) | MIB-II (`1.3.6.1.2.1.1.*`, `1.3.6.1.2.1.2.*`), Host-Resources-MIB (`1.3.6.1.2.1.25.3.2.1.*`, `1.3.6.1.2.1.25.3.5.1.*`), and Printer-MIB (`1.3.6.1.2.1.43.*`) |
| **Embedded Web Server (EWS)** | `80`, `443` | HTTP / HTTPS | HTML device status dashboard (`/`) plus JSON API (`/api/v1/status`, `/api/v1/supplies`, `/api/v1/jobs`, `/api/v1/display`) |

!!! info "No SSH by default"
    Enterprise network printers do not expose interactive SSH shells. `ServiceEnabled("ssh")` returns `false`, while `snmp` (`:161/udp`) and `https` (`:443/tcp`) are enabled by default alongside the custom listeners on `:9100`, `:631`, and `:80`.

## Built-In Hardware Profiles

Set `config.profile` to select a vendor hardware profile. Each profile populates consistent model strings, firmware versions, SNMP enterprise `sysObjectID` values, EWS `Server` headers, MAC OUI prefixes, and default toner cartridges.

| Profile (`config.profile`) | Model | Manufacturer | Color MFP | Default Firmware | `sysObjectID` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `hp_laserjet` *(default)* | `HP LaserJet Enterprise M609dn` | HP | No | `2411097_060461` | `.1.3.6.1.4.1.11.2.3.9.1` |
| `canon_imagerunner` | `Canon imageRUNNER ADVANCE DX C5860i` | Canon | Yes | `05.08` | `.1.3.6.1.4.1.1602.4.11` |
| `ricoh_im` | `Ricoh IM C4500 MFP` | Ricoh | Yes | `2.07` | `.1.3.6.1.4.1.367.1.1` |
| `xerox_altalink` | `Xerox AltaLink C8155 MFP` | Xerox | Yes | `114.009.020.05900` | `.1.3.6.1.4.1.253.8.62.1.3.2.1` |

## Scenario Configuration

Add a printer to any scenario file (see [Scenarios](../operate/scenarios.md)) or register one dynamically through the control plane (`POST /_admin/twins/devices`):

```yaml
devices:
  - id: prt01
    vendor: printer
    ip: 10.10.0.50
    hostname: prt01.net.simverse
    config:
      profile: hp_laserjet
      display_message: "Ready - Floor 2 Copy Room"
      community: public
      location: "Building 1, Floor 2"
      contact: "printops@simverse.local"
```

### Supported `config` Fields

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | string | `hp_laserjet` | Built-in profile (`hp_laserjet`, `canon_imagerunner`, `ricoh_im`, `xerox_altalink`) |
| `manufacturer` | string | *(from profile)* | Overrides manufacturer name |
| `model` | string | *(from profile)* | Overrides hardware model name |
| `firmware` | string | *(from profile)* | Overrides firmware revision string |
| `hostname` | string | short twin hostname | Overrides SNMP `sysName` and IPP `printer-name` |
| `serial` | string | deterministic per ID | Overrides device serial number |
| `mac_address` | string | deterministic per ID | Overrides Ethernet MAC address |
| `display_message` | string | `"Ready"` | Initial console LCD display string |
| `online` | bool | `true` | Controls online/offline state across PJL, IPP, SNMP, and EWS |
| `page_count` | int | *(from profile)* | Starting lifetime page counter (`prtMarkerLifeCount`) |
| `community` | string | `"public"` | Shorthand for `snmp.community` |
| `location` | string | `"Building 1, Floor 2"` | Shorthand for `snmp.sys_location` |
| `contact` | string | `"printops@simverse.local"` | Shorthand for `snmp.sys_contact` |
| `supplies[]` | list | CMYK toner set | Custom supplies (`index`, `color`, `description`, `level`, `max_capacity`) |
| `trays[]` | list | Trays 1–3 | Custom paper trays (`index`, `name`, `description`, `media_size`, `level`, `max_capacity`) |
| `jobs[]` | list | `[]` | Pre-seeded print job history |
| `snmp` | object | `{}` | `{ enabled, community, sys_descr, sys_object_id, sys_location, sys_contact }` |
| `services` | object | all `true` | `{ jetdirect, ipp, http, https, snmp }` booleans to toggle listeners dynamically |

## HP JetDirect & PJL (`:9100/tcp`)

JetDirect (also called AppSocket) accepts raw TCP streams containing Printer Job Language (PJL) commands optionally framed by Universal Exit Language (`\x1b%-12345X`) markers, followed by PostScript, PCL, PDF, or plain-text print payloads.

### Query Device Identity & Modify LCD Display

```bash
# Query model ID, status, page count, and hardware config
printf '\033%%-12345X@PJL INFO ID\r\n@PJL INFO STATUS\r\n@PJL INFO PAGECOUNT\r\n@PJL INFO CONFIG\r\n\033%%-12345X' \
  | nc -w 2 10.10.0.50 9100

# Update the live front-panel LCD banner (immediately reflected in SNMP and EWS)
printf '@PJL RDYMSG DISPLAY="INSERT COIN"\r\n@PJL INFO STATUS\r\n' \
  | nc -w 2 10.10.0.50 9100
```

### Submit a PJL-Framed or Raw Print Job

```bash
# Submit a PostScript print job with explicit job name and copy count
printf '\033%%-12345X@PJL JOB NAME="Q4 Report"\r\n@PJL SET COPIES=2\r\n@PJL ENTER LANGUAGE = POSTSCRIPT\r\n%%!PS-Adobe-3.0\n%%%%Pages: 3\n(Quarterly Summary) show\nshowpage\n\033%%-12345X@PJL EOJ\r\n\033%%-12345X' \
  | nc -w 2 10.10.0.50 9100

# Or send raw plain text directly to port 9100
printf 'Hello from Simverse\n' | nc -w 2 10.10.0.50 9100
```

Each print job increments `page_count` (and SNMP `prtMarkerLifeCount`), decrements toner levels slightly, persists in SQLite, and publishes an `audit` telemetry event with `protocol: "jetdirect"`. PJL `RDYMSG` changes publish a `warn`-severity `audit` event so security monitoring scenarios can detect unauthorized console tampering.

## Internet Printing Protocol (`:631/http`)

IPP transports binary RFC 8010 messages inside HTTP `POST` requests with `Content-Type: application/ipp`. Standard CUPS utilities (`ipptool`, `lp`, `lpstat`, `cancel`) and custom IPP clients can interact directly with `ipp://10.10.0.50:631/ipp/print`.

### Supported IPP Operations

| Operation | Code | Behavior |
| :--- | :--- | :--- |
| `Get-Printer-Attributes` | `0x000B` | Returns `printer-name`, `printer-make-and-model`, `printer-state`, `printer-state-message`, `printer-uri-supported`, `document-format-supported`, `ipp-versions-supported`, and counters |
| `Print-Job` | `0x0002` | Persists a new print job (incrementing page count and decrementing toner), publishes telemetry, and returns `job-id`, `job-uri`, and `job-state` |
| `Get-Jobs` | `0x000A` | Lists active and/or completed jobs (honoring `which-jobs`: `all`, `not-completed`, or `completed`) |
| `Get-Job-Attributes` | `0x0009` | Returns attributes for a single job by `job-id` or `job-uri` |
| `Cancel-Job` | `0x0008` | Cancels an active job by `job-id` or `job-uri`, transitions `job-state` to `7` (`canceled`), and publishes telemetry |
| `Validate-Job` | `0x0004` | Validates job attributes without creating a job |

### Example: Inspect and Print with CUPS / `ipptool`

```bash
# Query printer attributes using ipptool
ipptool -tv ipp://10.10.0.50:631/ipp/print get-printer-attributes.test

# Submit a PDF file via CUPS lp
lp -h 10.10.0.50:631 -d print -t "Network Diagram" diagram.pdf
```

## SNMP Printer-MIB (`:161/udp`)

The printer twin responds to SNMPv1 and SNMPv2c `GetRequest`, `GetNextRequest`, and `GetBulkRequest` packets using the configured community string (default `public`). Requests with a mismatched community string are dropped silently.

| OID | MIB Object | Value |
| :--- | :--- | :--- |
| `1.3.6.1.2.1.1.1.0` | `sysDescr` | Vendor description including serial, model, and firmware |
| `1.3.6.1.2.1.1.2.0` | `sysObjectID` | Profile vendor enterprise OID (HP, Canon, Ricoh, or Xerox) |
| `1.3.6.1.2.1.1.5.0` | `sysName` | Device hostname |
| `1.3.6.1.2.1.25.3.2.1.2.1` | `hrDeviceType.1` | `.1.3.6.1.2.1.25.3.1.5` (`hrDevicePrinter`) |
| `1.3.6.1.2.1.25.3.2.1.3.1` | `hrDeviceDescr.1` | Full hardware model name |
| `1.3.6.1.2.1.25.3.2.1.5.1` | `hrDeviceStatus.1` | `2` (`running`), `3` (`warning` on low toner), or `5` (`down` when offline/empty) |
| `1.3.6.1.2.1.43.5.1.1.16.1` | `prtGeneralPrinterName.1` | Printer hostname |
| `1.3.6.1.2.1.43.5.1.1.17.1` | `prtGeneralSerialNumber.1` | Printer serial number |
| `1.3.6.1.2.1.43.10.2.1.4.1.1` | `prtMarkerLifeCount.1.1` | Live lifetime page counter (`Counter32`) |
| `1.3.6.1.2.1.43.11.1.1.6.1.{1..4}` | `prtMarkerSuppliesDescription` | Black, Cyan, Magenta, and Yellow toner cartridge descriptions |
| `1.3.6.1.2.1.43.11.1.1.9.1.{1..4}` | `prtMarkerSuppliesLevel` | Live Black, Cyan, Magenta, and Yellow toner levels (0–100) |
| `1.3.6.1.2.1.43.16.5.1.2.1.1` | `prtConsoleDisplayBufferText.1.1` | Live console LCD display text (tracks PJL `RDYMSG` and EWS changes) |

```bash
# Walk Printer-MIB supplies and console display
snmpwalk -v2c -c public 10.10.0.50 1.3.6.1.2.1.43.11.1.1
snmpget -v2c -c public 10.10.0.50 \
  1.3.6.1.2.1.43.10.2.1.4.1.1 \
  1.3.6.1.2.1.43.16.5.1.2.1.1
```

## Embedded Web Server (`:80/http`, `:443/https`)

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Vendor-styled HTML Embedded Web Server dashboard (LCD display, supplies, trays, recent jobs) |
| `GET /api/v1/status` | Full device telemetry JSON (model, firmware, serial, page count, supplies, trays, job counts) |
| `GET /api/v1/supplies` | Current toner cartridge levels and paper tray capacities |
| `POST /api/v1/supplies/refill` | Refill one color (`{"color":"black","level":100}`) or all cartridges (`{}`) |
| `GET /api/v1/jobs` | List all persisted print jobs |
| `POST /api/v1/jobs` | Submit a print job via JSON (`name`, `user`, `format`, `pages`, `content`) |
| `GET /api/v1/jobs/{id}` | Inspect a single print job |
| `DELETE /api/v1/jobs/{id}` | Cancel an active print job by ID |
| `GET /api/v1/display` | Read the current front-panel LCD banner and online status |
| `POST /api/v1/display` | Update the front-panel LCD banner (`{"message":"Paper Jam"}`) |

```bash
# Inspect status and supplies over HTTP or HTTPS
curl -s http://10.10.0.50/api/v1/status | jq .
curl -s http://10.10.0.50/api/v1/supplies | jq .

# Update the console display message via EWS API
curl -s -X POST http://10.10.0.50/api/v1/display \
  -H "Content-Type: application/json" \
  -d '{"message":"Scheduled Maintenance"}' | jq .
```

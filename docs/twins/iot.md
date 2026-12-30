# IoT & Smart-Building Twin (`iot`)

<div class="sv-banner" markdown="1">
The IoT & Smart-Building twin (`internal/twins/devices/iot`) simulates physical security cameras, network video recorders, MQTT building gateways, access-control badge panels, and BACnet/IP HVAC thermostats across **MQTT 3.1.1** (`:1883/tcp`), **RTSP** (`:554/tcp`), **BACnet/IP** (`:47808/udp`), **HTTP/HTTPS** (`:80`, `:443`), and **SNMPv1/v2c** (`:161/udp`).
</div>

<span class="sv-pill">Vendor: `iot`</span> <span class="sv-pill">Default Profile: `axis_camera`</span> <span class="sv-pill">Default Auth: `admin` / `simverse`</span>

All protocol surfaces share a single persisted state record in the Simverse store (`device:<id>`). A topic published over MQTT `:1883` is immediately readable via `GET /api/v1/topics`, and a firmware upgrade posted to `POST /api/v1/firmware` updates SNMP `sysDescr`, ONVIF `GetDeviceInformation`, Axis VAPIX, and Hikvision ISAPI responses simultaneously.

## Protocols & Ports

Each profile activates only the listeners realistic for that class of hardware, and individual services can be toggled under `config.services`.

| Protocol | Port / Transport | Purpose |
| :--- | :--- | :--- |
| **HTTP** | `:80/tcp` | Management UI, ONVIF SOAP, Axis VAPIX, Hikvision ISAPI, and `/api/v1/*` REST API |
| **HTTPS** | `:443/tcp` | TLS-wrapped HTTP surface (Simverse CA by default, or optional self-signed vendor certificate) |
| **SNMPv1/v2c** | `:161/udp` | MIB-II (`sysDescr`, `sysObjectID`, `sysUpTime`, `sysName`, `sysLocation`, `ifTable`) and `ENTITY-MIB` |
| **RTSP** | `:554/tcp` | Live H.264 stream negotiation (`OPTIONS`, `DESCRIBE`, `SETUP`, `PLAY`, `PAUSE`, `TEARDOWN`) |
| **MQTT 3.1.1** | `:1883/tcp` | Binary publish/subscribe broker with QoS 0/1/2 acknowledgments, retained messages, and `+`/`#` wildcards |
| **BACnet/IP** | `:47808/udp` | BVLC (`0x81`) `Who-Is` / `I-Am` discovery and `ReadProperty` device metadata queries |

## Built-In Device Profiles

Set `config.profile` to switch hardware identity, active ports, default sensor readings, SNMP `sysObjectID`, and BACnet device numbers:

| Profile | Emulated Hardware | Active Ports | SNMP `sysObjectID` | BACnet Device ID |
| :--- | :--- | :--- | :--- | :--- |
| `axis_camera` *(default)* | AXIS P3265-LVE Network Camera | `:80`, `:443`, `:161/udp`, `:554/tcp` | `.1.3.6.1.4.1.368.1.2.3265` | `103265` |
| `hikvision_nvr` | Hikvision DS-7616NI-K2 NVR | `:80`, `:443`, `:161/udp`, `:554/tcp` | `.1.3.6.1.4.1.39165.1.7616` | `107616` |
| `mqtt_gateway` | Smart-Building IoT MQTT Gateway (`SB-GW-400`) | `:80`, `:443`, `:161/udp`, `:1883/tcp`, `:47808/udp` | `.1.3.6.1.4.1.41112.1.400` | `200400` |
| `badge_controller` | HID VertX V1000 Access Controller | `:80`, `:443`, `:161/udp`, `:1883/tcp` | `.1.3.6.1.4.1.20162.1.1000` | `301000` |
| `smart_thermostat` | Honeywell Commercial `T10-BAC-Pro` Thermostat | `:80`, `:443`, `:161/udp`, `:1883/tcp`, `:47808/udp` | `.1.3.6.1.4.1.2136.1.200` | `400200` |

## Minimal Scenario YAML

Declare one or more IoT devices in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: cam-lobby01
    vendor: iot
    ip: 10.10.2.10
    hostname: cam-lobby01.net.simverse
    config:
      profile: axis_camera
      location: "Building A - Main Lobby"
      username: admin
      password: simverse
      community: public

  - id: bms-gw01
    vendor: iot
    ip: 10.10.2.20
    hostname: bms-gw01.net.simverse
    config:
      profile: mqtt_gateway
      bacnet_device_id: 200400
      bacnet_vendor_id: 260
      topics:
        building/floor2/temperature: "22.8"

  - id: panel-north01
    vendor: iot
    ip: 10.10.2.30
    hostname: panel-north01.net.simverse
    config:
      profile: badge_controller
```

## Configuration Options

All fields under `config` are optional; omitted fields inherit defaults from the selected `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `axis_camera` | Device profile (`axis_camera`, `hikvision_nvr`, `mqtt_gateway`, `badge_controller`, `smart_thermostat`) |
| `hostname` | `string` | short device hostname | Device short hostname reported in SNMP `sysName`, Axis VAPIX, ISAPI, and BACnet `object-name` |
| `manufacturer` | `string` | profile default | Vendor string returned by ONVIF and `/api/v1/info` |
| `model` | `string` | profile default | Model name returned across HTTP, SNMP, RTSP SDP, and BACnet |
| `serial` | `string` | deterministic per ID | Hardware serial number |
| `mac_address` | `string` | deterministic vendor OUI | Ethernet MAC address |
| `location` | `string` | profile default | Physical installation location (also populates SNMP `sysLocation`) |
| `username` / `password` | `string` | `admin` / `simverse` | HTTP Basic auth credentials (and MQTT credentials when supplied or enforced) |
| `auth_required` | `bool` | `true` when credentials set | Set `false` (or set `username: ""` and `password: ""`) to allow unauthenticated HTTP API access |
| `mqtt_auth_required` | `bool` | `false` | Require MQTT `CONNECT` username/password matching `username`/`password` |
| `community` | `string` | `public` | Shorthand for `snmp.community` |
| `firmware_version` | `string` | profile default | Overrides initial firmware version |
| `rtsp_path` | `string` | profile default | Default RTSP media path (for example `/axis-media/media.amp`) |
| `bacnet_device_id` | `uint32` | profile default | BACnet Device object instance number (`0..4194302`) |
| `bacnet_vendor_id` | `uint16` | profile default | BACnet ASHRAE vendor identifier |
| `topics` | `map` | profile defaults | Initial retained MQTT topics (`topic: "payload"`) |
| `sensors` | `map` | profile defaults | Initial sensor values (`name: number` or full sensor object) |
| `doors` | `list` | profile defaults | Door definitions (`id`, `name`, `state`) for `badge_controller` |
| `services` | `object` | profile defaults | Per-protocol boolean toggles: `http`, `https`, `snmp`, `rtsp`, `mqtt`, `bacnet` |
| `tls.appliance_cert` | `bool` | `false` | Serve a self-signed vendor TLS certificate on `:443` instead of the Simverse Root CA |

## Wire Protocols & Examples

### MQTT 3.1.1 (`:1883/tcp`)

The MQTT handler implements binary MQTT 3.1.1 packet framing—`CONNECT`/`CONNACK`, `SUBSCRIBE`/`SUBACK` (with immediate delivery of matching retained messages and `+`/`#` wildcard matching), `UNSUBSCRIBE`/`UNSUBACK`, `PUBLISH` (QoS 0, QoS 1 `PUBACK`, QoS 2 `PUBREC`/`PUBREL`/`PUBCOMP`), `PINGREQ`/`PINGRESP`, and `DISCONNECT`.

```bash
# Subscribe to all floor 2 sensor topics (receives retained values immediately)
mosquitto_sub -h 10.10.2.20 -p 1883 -t "building/floor2/#" -v

# Publish a retained reading at QoS 1
mosquitto_pub -h 10.10.2.20 -p 1883 -q 1 -r \
  -t "building/floor2/humidity" -m "48.5"
```

### RTSP (`:554/tcp`)

Cameras and NVRs serve RTSP 1.0 session negotiation (`OPTIONS`, `DESCRIBE`, `SETUP`, `PLAY`, `PAUSE`, `GET_PARAMETER`, `TEARDOWN`), echoing `CSeq`, generating tracked `Session` IDs, and returning an SDP (`v=0`) H.264 stream description on `DESCRIBE`.

```bash
# Inspect stream capabilities and SDP description
printf 'DESCRIBE rtsp://10.10.2.10:554/axis-media/media.amp RTSP/1.0\r\nCSeq: 1\r\nAccept: application/sdp\r\n\r\n' \
  | nc 10.10.2.10 554
```

### BACnet/IP (`:47808/udp`)

Building gateways and HVAC thermostats parse BACnet Virtual Link Control (`0x81`) `Original-Unicast-NPDU` (`0x0A`) and `Original-Broadcast-NPDU` (`0x0B`) datagrams. An unconfirmed `Who-Is` (`0x10 0x08`) matching the device instance range receives a standards-compliant `I-Am` (`0x10 0x00`) carrying the device object identifier, max APDU length (`1476`), segmentation support, and vendor ID. Confirmed `ReadProperty` requests for `object-name`, `model-name`, `vendor-name`, and `firmware-revision` are also supported.

```bash
# Send a raw BACnet/IP Who-Is broadcast datagram and inspect the I-Am reply
python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.sendto(bytes.fromhex("810b000801001008"), ("10.10.2.20", 47808))
print(s.recvfrom(1024)[0].hex())
'
```

### HTTP / HTTPS (`:80` and `:443`)

| Endpoint | Methods | Description |
| :--- | :--- | :--- |
| `/onvif/device_service` | `POST` | ONVIF SOAP `GetCapabilities` (pre-auth) and `GetDeviceInformation` |
| `/axis-cgi/param.cgi` | `GET`, `POST` | Axis VAPIX parameter listing (`action=list&group=...`) and updates (`action=update`) |
| `/ISAPI/System/deviceInfo` | `GET`, `PUT` | Hikvision ISAPI XML device metadata retrieval and `deviceName` update |
| `/api/v1/info` | `GET` | Full JSON device inventory, active protocols, RTSP URL, and BACnet identity |
| `/api/v1/topics` | `GET`, `POST` | List stored MQTT topics or publish a topic payload (fanned out to live MQTT subscribers) |
| `/api/v1/sensors` | `GET`, `PUT` | Read or update sensor values and setpoints (supports `/api/v1/sensors/<name>`) |
| `/api/v1/doors` | `GET`, `POST` | Read door status and badge swipe logs; lock, unlock, or record badge swipes (`/api/v1/doors/<id>/<action>`) |
| `/api/v1/firmware` | `GET`, `POST` | Inspect firmware version and upgrade history, or perform a simulated firmware upgrade |
| `/`, `/status`, `/healthz` | `GET` | Unauthenticated landing page and lightweight health/status endpoints |

```bash
# Axis VAPIX parameter query
curl -u admin:simverse "http://10.10.2.10/axis-cgi/param.cgi?action=list&group=Brand"

# Hikvision ISAPI deviceInfo XML
curl -u admin:simverse "http://10.10.2.11/ISAPI/System/deviceInfo"

# ONVIF SOAP GetDeviceInformation
curl -u admin:simverse -X POST "http://10.10.2.10/onvif/device_service" \
  -H "Content-Type: application/soap+xml" \
  -d '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>'

# Unlock a door and record a badge swipe on a badge_controller
curl -u admin:simverse -X POST "http://10.10.2.30/api/v1/doors/door-1/unlock" \
  -H "Content-Type: application/json" -d '{"badge_id":"HID-004819"}'

# Trigger a simulated firmware upgrade
curl -u admin:simverse -X POST "http://10.10.2.10/api/v1/firmware" \
  -H "Content-Type: application/json" -d '{"version":"11.12.01","sha256":"e3b0c442"}'
```

### SNMPv1/v2c (`:161/udp`)

Responds to `GetRequest`, `GetNextRequest`, and `GetBulkRequest` queries matching the configured community string (default `public`), silently dropping mismatched communities like a real SNMP agent.

```bash
snmpwalk -v2c -c public 10.10.2.10 1.3.6.1.2.1.1
```

## Telemetry Events

When attached to a Simverse `TelemetryBus`, the `iot` twin publishes structured events queryable via `GET /_admin/events` (see [Control Plane](../operate/control-plane.md)):

- **`iot` (`info`)**: MQTT publishes, RTSP `PLAY`/`TEARDOWN`, BACnet `Who-Is` discoveries, VAPIX/ISAPI config updates, and sensor changes.
- **`security` (`info`/`warn`)**: Door lock/unlock actions and badge swipe events (with `warn` severity on unlocks and denied badges).
- **`audit` (`warn`)**: Firmware upgrades (`POST /api/v1/firmware`) recording previous and target versions.
- **`auth` (`warn`)**: HTTP Basic Auth failures (`401`) and MQTT `CONNECT` credential rejections (`CONNACK 0x04`).

## Persistence & Snapshots

Mutable state—topics, sensor readings, door states, badge swipe logs, firmware upgrades, and VAPIX/ISAPI parameters—is persisted under `device:<id>` in the shared Simverse store (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or restoring a snapshot deterministically reverts all protocol surfaces to baseline state.

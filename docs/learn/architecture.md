# Architecture & Core Concepts

<div class="sv-banner" markdown="1">
Simverse consolidates DNS, dynamic TLS, HTTP/HTTPS SaaS emulation, L4 network device protocols, fault injection, and deterministic state storage into one zero-CGO Go binary (`simversed`).
</div>

## System Topology

```mermaid
flowchart LR
    Client["Automation / CLI / Browser"] -->|"*.simverse :53"| DNS["Embedded Split-DNS (miekg/dns)"]
    Client -->|"HTTPS :443 (SNI)"| Router["Host / SNI Router + Dynamic CA"]
    Client -->|"10.10.0.0/16 TUN / WG"| WG["Local TUN / wireguard-go + gVisor Netstack"]
    Client -->|"HTTP :9090"| Admin["Control Plane (/_admin)"]

    Router --> Faults["Fault Engine & Audit Middleware"]
    WG --> NetRouter["Virtual Device & CustomPorts Dispatcher"]
    NetRouter --> Faults

    Faults --> SaaS["50 SaaS & Cloud/SecOps Twins (*.simverse)"]
    Faults --> NetDev["7 Network Vendors · 86 Profiles"]
    Faults --> Endpoints["Windows / Linux / macOS Endpoints"]
    Faults --> Infra["IoT, ICS, BMC, DB, AD DC, K8s, Storage, WebApp"]

    SaaS --> Store[("Unified Store: SQLite WAL / PostgreSQL")]
    NetDev --> Store
    Endpoints --> Store
    Infra --> Store
    Admin --> Store

    Infra -->|"TelemetryEvent"| Bus["TelemetryBus (/_admin/events)"]
    Bus -->|"Live Ingest"| SaaS
```

## Core Components

### 1. Dynamic TLS Root CA (`internal/core/ca.go`)
On first startup, `simversed` generates an ECDSA P-256 Root CA persisted in `SIMVERSE_DATA_DIR` (`ca.pem` + `ca-key.pem`). Every incoming HTTPS handshake invokes `tls.Config.GetCertificate`, which mints and caches a valid leaf certificate matching the exact SNI hostname (`github.simverse`, `fw01.net.simverse`) or virtual IP address (`10.10.0.1`).

### 2. Embedded Split-DNS (`internal/core/dns.go`)
Powered by `github.com/miekg/dns` on `:53/udp` and `:53/tcp`:

- Any `*.<TLD>` query (e.g., `github.simverse`, `jira.simverse`, `slack.simverse`) returns `SIMVERSE_DNS_INGRESS_IP` (default `127.0.0.1`).
- Registered `DeviceTwin` hostnames (e.g., `fw01.net.simverse`, `sw01.net.simverse`) automatically resolve to their dedicated virtual IP inside `10.10.0.0/16`.
- Non-matching domains return `NXDOMAIN` (or forward upstream if `SIMVERSE_DNS_UPSTREAM` is configured).

### 3. Host/SNI Multiplexer & Shared Middleware (`internal/core/router.go`)
All SaaS twins share a single HTTP (`:8080`) and HTTPS (`:8443`) listener. Every inbound request automatically passes through:

1. **Fault Injection** (`internal/core/fault.go`): latency, jitter, HTTP status override (`429`/`500`), or connection drop.
2. **Audit Recording** (`internal/store/audit.go`): captures protocol, twin, method, host, path, redacted auth headers, body snapshot, status code, duration, and any applied fault.

### 4. Virtual Device Networking & Dynamic Custom Ports (`netrouter.go`, `netstack_host.go`)
See [Virtual Networking & WireGuard](../operate/virtual-networking.md) for a deep dive into Tier 1 (`ip route add local` + `LocalAddr()`), Direct Local TUN (`-enable-tun`), and Tier 2 (`wireguard-go` + gVisor userspace netstack). Beyond built-in SSH, SNMP, HTTPS, SMB, WinRM, and DCOM listeners, any `DeviceTwin` can implement `core.CustomPortsTwin` (`CustomTCPTwin`, `CustomUDPTwin`, `CustomHTTPTwin`) to bind arbitrary ports such as PostgreSQL (`:5432`), Redis (`:6379`), LDAP (`:389`), MQTT (`:1883`), Modbus (`:502`), IPMI (`:623/udp`), IPP (`:631`), SIP (`:5060`), or Kubernetes (`:6443`) with full fault injection and audit support.

### 5. Cross-Twin Telemetry Bus (`internal/core/telemetry.go`)
Twins implementing `core.TelemetryAware` publish operational and security events to a shared in-process `TelemetryBus` (queryable via `GET /_admin/events`). Live subscribers such as the built-in [SIEM twin](../twins/siem.md) automatically ingest events emitted across device and cloud twins.

### 6. Unified Persistence (`internal/store/`)
All SaaS and Device twins store state through `store.RecordRepository` using UUIDv7 primary keys, RFC3339 UTC timestamps, and cross-dialect SQL rebinding (`?` -> `$1`). That guarantees:

- Identical behavior on embedded SQLite locally and PostgreSQL in scaled environments.
- Instant cross-twin `POST /_admin/snapshot` and `POST /_admin/rollback`.
- Shared live state across protocols on the same device (e.g., PAN-OS XML API + SSH, Cisco IOS SSH + SNMPv2c).

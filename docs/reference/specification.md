# Simverse — Working Specification (v0.1)

> **Status:** v0.1 Reference Implementation  
> This page mirrors the architectural contract implemented in Simverse v0.1.

## 1. System Overview

**Simverse** is a lightweight, deterministic simulation engine that emulates SaaS APIs and network devices behind a unified custom domain namespace (`*.simverse`). It runs as a single compiled Go binary (`simversed`, `CGO_ENABLED=0`) packaged inside a minimal Docker container, allowing identical deployments on a local workstation or a cloud VM.

### Primary Goals
- **Zero Blast Radius:** Safely test destructive security automation (credential revocation, firewall rule pushes, host/port isolation) against stateful behavioral clones.
- **Environment Portability:** Decouple client configuration (`github.simverse`, `jira.simverse`, `10.10.x.x`) from physical infrastructure so switching between local Docker and a cloud VM requires only a DNS/routing update.
- **Lightweight Footprint:** Run dozens of simulated SaaS services and network devices from a single process with minimal memory overhead.

## 2. Tech Stack Summary

| Layer | Implementation | Go Package |
| :--- | :--- | :--- |
| **Runtime** | Single static Go binary (`simversed`) | Go 1.26 (`CGO_ENABLED=0`) |
| **Deployment** | Multi-stage Alpine container | `Dockerfile` + `docker-compose.yml` |
| **Domain & TLS** | Configurable TLD (`*.simverse`) + auto-generated ECDSA Root CA | `crypto/tls`, `crypto/x509` |
| **Split-DNS** | Embedded `:53/udp` & `:53/tcp` server | `github.com/miekg/dns` |
| **Virtual Network** | `10.10.0.0/16` Tier 1 `LocalAddr()`, Direct Local TUN, & Tier 2 embedded WireGuard + multi-hop L3/L2 topology | `golang.zx2c4.com/wireguard` + `gvisor.dev/gvisor` |
| **Persistence** | Embedded SQLite WAL (default) & PostgreSQL via DSN | `modernc.org/sqlite` + `github.com/jackc/pgx/v5/stdlib` |
| **Device Protocols** | SSH, SNMPv1/v2c, SMB2/3 + DCE/RPC, WMI/DCOM, WinRM, plus `CustomPortsTwin` (SQL, LDAP/KRB, MQTT, Modbus, S7, OPC-UA, Redfish/IPMI, JetDirect/IPP, SIP, SMTP/IMAP, RADIUS, S3, K8s/Docker) | `golang.org/x/crypto/ssh`, `github.com/gosnmp/gosnmp`, pure-Go stdlib codecs |
| **Telemetry Bus** | In-process pub/sub ring buffer (`/_admin/events`) with live SIEM ingestion | `internal/core/telemetry.go` |

## 3. Core Go Interfaces

```go
// SaaSTwin handles HTTP/HTTPS traffic routed by hostname (e.g., "github.simverse").
type SaaSTwin interface {
    Name() string
    Hostnames() []string
    Handler() http.Handler
    Seed(ctx context.Context, data map[string]any) error
    Reset(ctx context.Context) error
}

// DeviceTwin handles L4/L7 traffic bound to a specific IP in the virtual CIDR.
type DeviceTwin interface {
    ID() string
    Vendor() string
    IP() netip.Addr
    Hostname() string // Auto-registered in embedded DNS (e.g., fw01.net.simverse)
    HandleSSH(ctx context.Context, conn net.Conn) error
    HandleSNMP(ctx context.Context, pdu []byte) ([]byte, error)
    HandleHTTP(w http.ResponseWriter, r *http.Request)
    Seed(ctx context.Context, data map[string]any) error
    Reset(ctx context.Context) error
}

// Optional DeviceTwin / SaaSTwin capabilities:
//   - CustomPortsTwin / CustomTCPTwin / CustomUDPTwin / CustomHTTPTwin (arbitrary L4/L7 ports)
//   - PortPolicyTwin, ServiceChangeNotifier, TLSCertTwin, DedicatedIPTwin
//   - TelemetryAware (publish/subscribe on shared TelemetryBus)
```

## 4. Built-In Twin Scope (`71` Twins · `149` Profiles)

- **Core Engine:** Dynamic TLS CA, embedded `*.simverse` Split-DNS (+ PTR), Host/SNI router, multi-hop L3/L2 topology engine, Direct Local TUN & embedded WireGuard, `CustomPortsTwin` arbitrary port dispatch, shared `TelemetryBus`, `/_admin` control plane (`reset`, `seed`, `twins`, `network`, `events`, `faults`, `snapshot`, `rollback`, `audit`, `ca.pem`, `wg-client.conf`), and SQLite/PostgreSQL backing store.
- **SaaS & Cloud/SecOps Control Planes (`50` built-in, auto-registered at boot):** 44 productivity, workspace, project, CRM, commerce, support, messaging, people-ops, AI, DevOps, edge, and identity SaaS APIs plus 6 Cloud IaaS & SecOps planes (`aws`, `siem`, `edr`, `servicenow`, `vault`, `threatintel`).
- **Device & Infrastructure Twins (`21` classes · `149` profiles):**
  - 7 network appliance vendors (`paloalto`, `cisco_ios`, `f5_bigip`, `fortinet`, `juniper`, `arista`, `aruba` — 86 profiles)
  - 3 endpoint OS classes (`linux`, `windows`, `macos` — 14 profiles)
  - 5 IoT, OT/ICS, OOB & peripheral classes (`iot`, `ics`, `bmc`, `printer`, `facility` — 23 profiles)
  - 6 data, directory, network service, compute, storage & web classes (`database`, `ad_dc`, `netservices`, `compute`, `storage`, `webapp` — 26 profiles)

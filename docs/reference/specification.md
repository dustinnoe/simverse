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
| **Virtual Network** | `10.10.0.0/16` Tier 1 `LocalAddr()` + Tier 2 embedded WireGuard | `golang.zx2c4.com/wireguard` + `gvisor.dev/gvisor` |
| **Persistence** | Embedded SQLite WAL (default) & PostgreSQL via DSN | `modernc.org/sqlite` + `github.com/jackc/pgx/v5/stdlib` |
| **Device Protocols** | PAN-OS XML API, Mock SSH CLI, SNMPv2c | `golang.org/x/crypto/ssh`, `github.com/gosnmp/gosnmp` |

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
```

## 4. v0.1 Milestone Scope

- **Core Engine:** Dynamic TLS CA, embedded `*.simverse` Split-DNS, Host/SNI router, `/_admin` control plane (`reset`, `seed`, `faults`, `snapshot`, `rollback`, `audit`, `ca.pem`, `wg-client.conf`), and SQLite/PostgreSQL backing store.
- **SaaS Twins:** GitHub, Jira, and Slack.
- **Network Device Twins:** Palo Alto PAN-OS firewall (`10.10.0.1`, XML API + SSH CLI) and Cisco IOS switch/router (`10.10.0.2`, SSH CLI + SNMPv2c).

# Simverse Field Guide

<div class="sv-banner" markdown="1">
Welcome to the **Simverse Field Guide**—a collection of conceptual guides explaining the networking, security, and systems architecture behind Simverse.

These articles are written for developers and engineers who understand core IT and CS fundamentals (HTTP, DNS, IP addressing, TLS, SQL, and containers) and want to understand how real infrastructure protocols fit together inside Simverse.
</div>

## How to Use This Guide

Read sequentially from Part 1 if you want a full mental model of how Simverse emulates cloud SaaS platforms and network appliances inside one process. Or jump directly to any topic—such as Split-DNS, dynamic TLS certificates, embedded WireGuard, or cross-dialect persistence—to see how that subsystem works and why it was designed that way.

---

## Part 1: Architecture & Foundations

Understand why stateful simulation matters for security automation and how Simverse consolidates an entire lab environment into one static Go binary.

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [Stateful Digital Twins and Zero-Blast-Radius Testing](digital-twins-and-cyber-ranges.md)
Compare stateless HTTP mocks against stateful behavioral clones, understand blast radius in incident-response automation, and see how SaaS and Device twins interact.
</div>

<div class="sv-card" markdown="1">
### [Single-Binary Simulation: Go Concurrency vs. Multi-Container Labs](single-binary-architecture.md)
See why Simverse compiles DNS, TLS, WireGuard, protocol handlers, and SQLite into a single `CGO_ENABLED=0` Go binary using under 40 MB of RAM.
</div>

</div>

---

## Part 2: Domains, TLS, Routing, and Virtual Subnets

Simverse presents realistic domain names, trusted HTTPS certificates, and dedicated device IP addresses to standard clients. These four guides explain the networking layers that make that work cleanly on laptops and cloud VMs.

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [Split-DNS and Private Top-Level Domains (`*.simverse`)](split-dns-and-private-domains.md)
Learn why system-wide DNS overrides and `/etc/hosts` fall short, how Windows NRPT and Linux `systemd-resolved` implement Split-DNS, and how Simverse's embedded `miekg/dns` server resolves twins.
</div>

<div class="sv-card" markdown="1">
### [Dynamic Root CAs, SNI, and On-the-Fly TLS Certificates](on-the-fly-tls-certificates.md)
Explore X.509 certificate chains, TLS Server Name Indication (SNI), IP SANs, and how Simverse mints trusted leaf certificates at handshake time from an auto-generated ECDSA Root CA.
</div>

<div class="sv-card" markdown="1">
### [Host/SNI Multiplexing, Shared Middleware, and Fallback Ports](ports-headers-and-routing.md)
Understand how one listener dispatches multiple `*.simverse` services via the `Host` header, enforces centralized fault injection and audit logging, and falls back to high ports without root privileges.
</div>

<div class="sv-card" markdown="1">
### [Virtual Device Subnets (`10.10.0.0/16`), Local Routing, and Embedded WireGuard](virtual-subnets-and-wireguard.md)
See why L4 device protocols require dedicated IPs, how Linux local loopback routes work (Tier 1), and how embedded `wireguard-go` + gVisor userspace netstack solves Windows and cloud routing (Tier 2).
</div>

</div>

---

## Part 3: Device Protocols, Chaos Engineering, and State Management

Once packets arrive at a twin, Simverse emulates real network gear protocols, injects controlled failures, and maintains deterministic state with atomic snapshots and audit logs.

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [Emulating Network Gear: SSH, SNMPv2c, and PAN-OS XML APIs](network-device-protocols.md)
Understand how automation controls firewalls and switches over SSH (`:22`), SNMPv2c (`:161/udp`), and XML APIs (`:443`)—and how Simverse keeps all protocols synchronized against one shared store.
</div>

<div class="sv-card" markdown="1">
### [Fault Injection, Rate Limiting, and Resilience Testing](fault-injection-and-chaos.md)
Learn how latency, jitter, HTTP `429`/`500` overrides, L4 packet drops, and probability rules uncover brittle retry and timeout logic before production incidents.
</div>

<div class="sv-card" markdown="1">
### [Cross-Dialect Persistence, Scenarios, Snapshots, and Audit Assertions](state-scenarios-and-snapshots.md)
See how Simverse supports both SQLite WAL and PostgreSQL with identical behavior using UUIDv7 and SQL rebinding, seeds labs from YAML, rolls back state atomically, and proves actions via `/_admin/audit`.
</div>

</div>

---

## Next Steps

Once you have the architectural concepts down, head to [Getting Started](../learn/getting-started.md) to launch a live Simverse instance, or review [Architecture & Core Concepts](../learn/architecture.md) for the condensed system diagram.

# Simverse Documentation (`v0.1`)

<div class="sv-banner" markdown="1">

**Simverse** is a lightweight, deterministic simulation engine that emulates SaaS APIs (`*.simverse`) and dedicated-IP network devices (`10.10.0.0/16`) from a single static Go binary (`simversed`) inside one minimal Docker container.

Use these guides to deploy Simverse locally or on a cloud VM, onboard Windows or Linux hosts, automate scenarios against GitHub, Jira, Slack, Palo Alto, Cisco IOS, Linux, and Windows twins, or author your own Go twins.

</div>

---

## Start Here

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [Getting Started](learn/getting-started.md)
Run `simversed` via Docker Compose or natively with Go, verify `/_admin/health`, and execute your first seeded security playbook.
</div>

<div class="sv-card" markdown="1">
### [Architecture & Core Concepts](learn/architecture.md)
Understand how dynamic TLS, Split-DNS, the Host/SNI router, two-tier virtual networking, and unified persistence fit inside one binary.
</div>

<div class="sv-card" markdown="1">
### [Single-Container Docker Deployment](learn/docker-deployment.md)
Configure `docker-compose.yml`, volumes, `CAP_NET_ADMIN`, and environment portability between workstation and cloud VMs.
</div>

<div class="sv-card" markdown="1">
### [Windows & Linux Host Onboarding](learn/host-onboarding.md)
Route `*.simverse` cleanly with Windows NRPT, trust the auto-generated Root CA, and import the embedded WireGuard profile.
</div>

</div>

---

## Simverse Field Guide

Want a deeper look at how Simverse's networking, TLS, device protocols, fault engine, and storage layer work under the hood? Explore the conceptual guides:

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [Browse the Simverse Field Guide](field-guide/index.md)
Nine technical deep dives covering stateful digital twins, single-binary concurrency, Split-DNS, dynamic TLS, WireGuard subnets, device protocols, fault injection, and snapshots.
</div>

<div class="sv-card" markdown="1">
### [Split-DNS & Private TLDs (`*.simverse`)](field-guide/split-dns-and-private-domains.md)
Understand how Windows NRPT, Linux `systemd-resolved`, and Simverse's embedded `miekg/dns` server route `.simverse` queries without affecting external DNS.
</div>

<div class="sv-card" markdown="1">
### [Virtual Subnets & Embedded WireGuard](field-guide/virtual-subnets-and-wireguard.md)
See why L4 device protocols need dedicated IPs inside `10.10.0.0/16` and how Linux local routes and embedded `wireguard-go` + gVisor netstack deliver packets.
</div>

<div class="sv-card" markdown="1">
### [Dynamic Root CAs & On-the-Fly TLS](field-guide/on-the-fly-tls-certificates.md)
Learn how Simverse's ECDSA Root CA uses TLS SNI and IP SANs to mint trusted leaf certificates at handshake time for domains and virtual device IPs.
</div>

</div>

---

## Simulated Twins

Browse the [Simulated Twins Overview](twins/index.md) for a side-by-side comparison of every built-in SaaS and device twin, its custom configuration options, and minimal startup YAML—or jump straight to a specific twin:

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [All Simulated Twins (Overview)](twins/index.md)
Compare every supported twin, see all configurable scenario fields, and copy minimal startup definitions.
</div>

<div class="sv-card" markdown="1">
### [GitHub SaaS Twin](twins/github.md)
REST v3 repositories, issues, comments, pull requests, collaborator removal, PAT revocation, and real outbound webhooks.
</div>

<div class="sv-card" markdown="1">
### [Jira SaaS Twin](twins/jira.md)
Projects, issues, comments, workflow transitions, and JQL query filtering over `/rest/api/3/` and `/rest/api/2/`.
</div>

<div class="sv-card" markdown="1">
### [Slack SaaS Twin](twins/slack.md)
Channels, `chat.postMessage`, history, user session revocation, and inspectable Slack event subscriptions.
</div>

<div class="sv-card" markdown="1">
### [Palo Alto PAN-OS Firewall Twin](twins/paloalto.md)
PAN-OS XML API (`:443`) synchronized live with an interactive mock SSH CLI (`:22`) on `10.10.0.1`.
</div>

<div class="sv-card" markdown="1">
### [Cisco IOS Switch/Router Twin](twins/cisco-ios.md)
Interactive Cisco IOS SSH CLI (`:22`) wired live into an SNMPv2c MIB-II responder (`:161`) on `10.10.0.2`.
</div>

<div class="sv-card" markdown="1">
### [Linux Server Twin](twins/linux.md)
Stateful Ubuntu, Debian, and RHEL hosts over SSH (`:22`) with `systemctl`, `dpkg`/`rpm`, user lockouts, and virtual files.
</div>

<div class="sv-card" markdown="1">
### [Windows Client Twin](twins/windows.md)
Dedicated-IP Windows endpoints over SMB2/3 + DCE/RPC (`:445`), WMI/DCOM (`:135`/`:49152`), OpenSSH (`:22`), and WinRM (`:5985`/`:5986`).
</div>

<div class="sv-card" markdown="1">
### [Writing Custom Twins](twins/custom-twins.md)
Implement the `SaaSTwin` or `DeviceTwin` Go interface and register new services with full TLS, DNS, fault, and audit support.
</div>

</div>

---

## Orchestration, Networking & Reference

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [Scenarios & Seeding](operate/scenarios.md)
Author declarative YAML/JSON scenarios to populate repos, tickets, channels, firewalls, and initial faults in one call.
</div>

<div class="sv-card" markdown="1">
### [Control Plane (`/_admin`) & Audit](operate/control-plane.md)
Complete API reference for `/_admin/reset`, `seed`, `faults`, `snapshot`, `rollback`, `audit`, `ca.pem`, and `wg-client.conf`.
</div>

<div class="sv-card" markdown="1">
### [Fault Injection & Chaos Testing](operate/fault-injection.md)
Inject per-twin latency, jitter, HTTP `429`/`500` errors, probabilistic failures, and L4 connection drops.
</div>

<div class="sv-card" markdown="1">
### [Virtual Networking & WireGuard](operate/virtual-networking.md)
How Simverse serves dedicated device IPs across `10.10.0.0/16` via Linux local routes, localhost fallback ports, or embedded WireGuard.
</div>

<div class="sv-card" markdown="1">
### [Persistence & Snapshots](operate/persistence.md)
Switch seamlessly between zero-dependency SQLite WAL and PostgreSQL via `SIMVERSE_DSN`, with instant atomic rollback.
</div>

<div class="sv-card" markdown="1">
### [Working Specification (v0.1)](reference/specification.md)
Reference architecture, technology choices, Go interfaces, and milestone scope.
</div>

</div>

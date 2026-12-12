# Simverse Documentation (`v0.1`)

<div class="sv-banner" markdown="1">

**Simverse** is a lightweight, deterministic simulation engine that emulates SaaS APIs (`*.simverse`) and dedicated-IP network devices (`10.10.0.0/16`) from a single static Go binary (`simversed`) inside one minimal Docker container.

Use these guides to deploy Simverse locally or on a cloud VM, onboard Windows or Linux hosts, automate scenarios against GitHub, Jira, Slack, Palo Alto, and Cisco IOS twins, or author your own Go twin plugins.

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

## Simulated Twins

<div class="sv-card-grid" markdown="1">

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

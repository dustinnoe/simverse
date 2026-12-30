# Simverse Documentation (`v0.1`)

<div class="sv-banner" markdown="1">

**Simverse** is a lightweight, deterministic simulation engine that emulates **71 built-in digital twins**—**50 SaaS & Cloud/SecOps control planes** (`*.simverse`) and **21 dedicated-IP device & infrastructure classes** across **149 profiles** (`10.10.0.0/16`)—from a single static Go binary (`simversed`) inside one minimal Docker container.

Use these guides to deploy Simverse locally or on a cloud VM, onboard Windows or Linux hosts, automate scenarios across network appliances, Windows/Linux/macOS endpoints, IoT & OT/ICS, BMCs, printers, VoIP/UPS, databases, Active Directory DC, Kubernetes, storage, web apps, and 50 SaaS/Cloud APIs, or author your own Go twins.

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

Browse the [Simulated Twins Overview](twins/index.md) for a side-by-side comparison of all **71 built-in twins** (**50 SaaS & Cloud/SecOps control planes** and **21 device & infrastructure classes**), or jump straight into a domain:

<div class="sv-card-grid" markdown="1">

<div class="sv-card" markdown="1">
### [All 71 Simulated Twins (Overview)](twins/index.md)
Compare every built-in SaaS, Cloud/SecOps, network, endpoint, IoT/ICS, data, and compute twin with auth schemes, ports, and YAML syntax.
</div>

<div class="sv-card" markdown="1">
### [Cloud IaaS & SecOps Control Planes](twins/aws.md)
AWS (IAM/EC2/S3/Secrets/IMDS), [SIEM / Splunk](twins/siem.md) (live TelemetryBus), [EDR / Falcon](twins/edr.md), [ServiceNow](twins/servicenow.md), [Vault](twins/vault.md), and [Threat Intel](twins/threatintel.md).
</div>

<div class="sv-card" markdown="1">
### [Workspace, DevOps & Business SaaS (44 APIs)](twins/microsoft365.md)
Microsoft 365, [Google Workspace](twins/google-workspace.md), [Okta](twins/okta.md), [GitHub](twins/github.md), [GitLab](twins/gitlab.md), [Jira](twins/jira.md), [Slack](twins/slack.md), [Salesforce](twins/salesforce.md), [Stripe](twins/stripe.md), [OpenAI](twins/openai.md), and 34 more.
</div>

<div class="sv-card" markdown="1">
### [Network Appliances (7 Vendors · 86 Profiles)](twins/paloalto.md)
[Palo Alto](twins/paloalto.md), [Cisco (10 OS families)](twins/cisco-ios.md), [Fortinet](twins/fortinet.md), [F5 BIG-IP](twins/f5-bigip.md), [Juniper](twins/juniper.md), [Arista](twins/arista.md), and [HPE Aruba](twins/aruba.md).
</div>

<div class="sv-card" markdown="1">
### [Windows, Linux & macOS Endpoints](twins/windows.md)
[Windows](twins/windows.md) (SMB2/3, DCE/RPC, WMI/DCOM, WinRM), [Linux](twins/linux.md) (Schema v1 SSH/systemd), and [macOS](twins/macos.md) (Sequoia/Sonoma/Ventura SSH + VNC/ARD).
</div>

<div class="sv-card" markdown="1">
### [IoT, OT/ICS, BMC & Office Peripherals](twins/iot.md)
[IoT & BMS](twins/iot.md) (MQTT/RTSP/BACnet/ONVIF), [OT/ICS PLCs](twins/ics.md) (Modbus/S7/OPC-UA), [BMCs](twins/bmc.md) (Redfish/IPMI), [Printers](twins/printer.md) (JetDirect/IPP), and [VoIP/UPS](twins/facility.md).
</div>

<div class="sv-card" markdown="1">
### [Databases, AD DC, Compute & Storage](twins/database.md)
[Databases](twins/database.md) (PG/MySQL/Redis/ES/MSSQL), [AD DC](twins/ad-dc.md) (LDAP/Kerberos), [Mail/Proxy/RADIUS](twins/netservices.md), [vCenter/K8s/Docker](twins/compute.md), [ONTAP/S3/Veeam](twins/storage.md), and [WebApps](twins/webapp.md).
</div>

<div class="sv-card" markdown="1">
### [Writing Custom Twins](twins/custom-twins.md)
Implement `SaaSTwin`, `DeviceTwin`, `CustomPortsTwin`, and `TelemetryAware` in Go with automatic TLS, Split-DNS, fault injection, and audit logging.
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
Complete API reference for `/_admin/reset`, `seed`, `events`, `faults`, `snapshot`, `rollback`, `audit`, `ca.pem`, and `wg-client.conf`.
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

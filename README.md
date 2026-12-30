# Simverse (`v0.1` Alpha)

**Simverse** is a lightweight, deterministic simulation engine that emulates **71 built-in digital twins**—**50 SaaS & Cloud/SecOps control planes** behind `*.simverse` and **21 dedicated-IP device & infrastructure classes** (149 profiles) across `10.10.0.0/16`—from a single static Go binary (`simversed`) packaged in a minimal Alpine Docker container, so you can test destructive security automation, discovery tooling, incident response playbooks, and infrastructure workflows with **zero blast radius**.

## Key Capabilities

- **Dynamic TLS Root CA & Split-DNS (`*.simverse`)**: Auto-generated Root CA (`GET /_admin/ca.pem`) minting leaf certs on-the-fly via TLS SNI + embedded `miekg/dns` server resolving SaaS twins, device A records, and traceroute PTR records.
- **50 Built-In SaaS, Cloud IaaS & SecOps Control Planes (Auto-Registered at Boot with Spec-Compliant Auth & OAuth 2.0)**:
  - **Cloud IaaS & SecOps Control Planes (6)**: AWS (IAM/STS, EC2, S3, Secrets Manager, IMDSv1/v2), SIEM / Splunk (HEC + SPL Search + live `TelemetryBus` ingestion), EDR / Falcon (host containment, detections, IOCs, RTR), ServiceNow (ITSM + CMDB Table API), HashiCorp Vault (KV v2, ECDSA PKI CA, Transit AES-GCM, seal/unseal), Threat Intel (VirusTotal v3 + AbuseIPDB v2).
  - **Productivity & Workspace Suites (12)**: Google Workspace (`gmail`, `calendar`, `sheets`, `drive`, `docs`, `chat`, `forms`, `admin` + OAuth2), Microsoft 365 / Graph (`outlook`, `calendar`, `onedrive`, `sharepoint`, `teams`, `entra` + OAuth2), Notion, Airtable, Confluence, Coda, Smartsheet, Miro, Calendly, Zoom, Dropbox, Box.
  - **Project & Task Management (7)**: Jira, Asana, Trello, Linear (GraphQL), Monday.com (GraphQL), ClickUp, Todoist.
  - **Commerce, Billing, Shipping & Intake (6)**: Stripe, Shopify (REST + GraphQL), Xero, Shippo, DocuSign, Typeform.
  - **CRM, Marketing, CMS, Support & Messaging (10)**: HubSpot, Salesforce (REST + SOQL + Composite), Mailchimp, Contentful (CMA/CDA/CPA), Zendesk, Intercom, Slack, Discord, Twilio (SMS/Voice/Verify), SendGrid.
  - **People Ops, AI, DevOps, Edge & Identity (9)**: BambooHR, Greenhouse, OpenAI (Chat/Responses/SSE/Embeddings), GitHub, GitLab, Vercel, Cloudflare, PagerDuty (REST v2 + Events v2), Okta.
- **21 Device & Infrastructure Twin Classes (`10.10.0.0/16` · 149 Profiles · 25+ Wire Protocols)**:
  - **Network Appliances (7 vendors · 86 profiles)**: Palo Alto PAN-OS & Panorama, Cisco (10 OS families: IOS/IOS-XE/NX-OS/ASA/XR/FTD/Viptela/ISE/AsyncOS/WLC), Fortinet FortiOS suite, F5 BIG-IP/BIG-IQ, Juniper Junos OS, Arista EOS, HPE Aruba (CX/AOS-S/ArubaOS/ClearPass).
  - **Endpoint OSes (3 classes · 14 profiles)**: Linux Server (Schema v1 Ubuntu/Debian/RHEL over SSH), Windows Client & Server (SMB2/3 + 7 DCE/RPC pipes, WMI/DCOM, WinRM, optional OpenSSH), macOS Endpoint (Sequoia/Sonoma/Ventura/Intel `zsh` + VNC/ARD `:5900`).
  - **IoT, OT/ICS, BMC & Peripherals (5 classes · 23 profiles)**: IoT & Smart-Building (MQTT `:1883`, RTSP `:554`, BACnet/IP `:47808`, ONVIF), OT/ICS PLCs & HMI (Modbus TCP `:502`, S7comm `:102`, OPC-UA `:4840`, EtherNet/IP `:44818`), Bare-Metal BMC (DMTF Redfish `:443`, IPMI/RMCP `:623/udp`), Network Printers/MFPs (JetDirect `:9100`, binary IPP `:631`, Printer-MIB), VoIP/UC & Data-Center Power (SIP `:5060`, APC/Eaton/Raritan PowerNet & UPS-MIB).
  - **Data, Directory, Compute, Storage & Web (6 classes · 26 profiles)**: Databases & Caches (PostgreSQL `:5432`, MySQL `:3306`, Redis `:6379`, Elasticsearch `:9200`, MSSQL `:1433`), Active Directory DC (LDAPv3 `:389`/LDAPS `:636`, Kerberos `:88`), Enterprise NetServices (SMTP/IMAP, Squid Proxy `:3128`, RADIUS/TACACS+, Infoblox WAPI), Compute (vCenter/ESXi, Proxmox, Kubernetes `:6443` + Kubelet `:10250`, Docker `:2375`), Storage & Backup (NetApp ONTAP, Synology DSM/FTP, MinIO S3 `:9000`, Veeam `:9419`), WebApps & Middleware (Nginx, Apache/PHP, IIS, Tomcat, Grafana, Jenkins).
- **Virtual Networking & Multi-Hop Topology**:
  - **Tier 1 (Linux / Docker)**: `ip route add local 10.10.0.0/16 dev lo` + `LocalAddr()` dispatch (with automatic localhost port-offset fallback—including `CustomPortsTwin` ports—when `NET_ADMIN` is unavailable).
  - **Direct Local TUN & Tier 2 WireGuard**: `-enable-tun` (Wintun / `/dev/net/tun` / `utun`) or embedded `wireguard-go` + gVisor userspace netstack (`:51820/udp`) with multi-hop L3/L2 routing, TTL/ICMP `traceroute`, weighted link failover, and FIFO link latency.
- **Control Plane & Telemetry Bus (`/_admin` on `:9090` / `admin.simverse`)**: Instant `reset`, YAML/JSON `seed`, live `events` (`TelemetryBus` -> SIEM ingestion), dynamic twin load/unload, per-twin chaos `faults`, named `snapshot`/`rollback`, and persistent `audit` query assertions.
- **Cross-Dialect Persistence**: Zero-dependency embedded SQLite (`modernc.org/sqlite`, default) or PostgreSQL (`pgx/v5`) via `SIMVERSE_DSN`.

## Quickstart

### Option 1: Docker Compose with GHCR Image (Recommended)

Download `docker-compose.release.yml` from [GitHub Releases](https://github.com/dustinnoe/simverse/releases) (no repo clone required):

```bash
docker compose -f docker-compose.release.yml up -d
```

Or build from a local clone:

```bash
docker compose up --build -d
```

### Option 2: Prebuilt Binary Archive or Go Source (Zero-Privilege Quick Test)

Download an OS/architecture archive from [GitHub Releases](https://github.com/dustinnoe/simverse/releases), extract it, and run:

```bash
./simversed -version
./simversed -scenario examples/scenarios/default.yaml -enable-dns=false -enable-wg=false
```

Or run directly from source (Go 1.26+):

```bash
go run ./cmd/simversed -scenario examples/scenarios/default.yaml -enable-dns=false -enable-wg=false
```

Check health and active twins:

```bash
curl http://127.0.0.1:9090/_admin/health
curl http://127.0.0.1:9090/_admin/twins
```

### Scenarios

- Shipped examples live in `examples/scenarios/` (`default.yaml`, `incident-response.yaml`, `linux-servers.yaml`, `windows-endpoints.yaml`, `enterprise-network.yaml`, `full-enterprise-range.yaml`).
- Place your own custom scenarios in the gitignored `scenarios/` directory (mounted in Docker Compose at `/etc/simverse/scenarios/local/`).

### Windows Host Onboarding

```powershell
.\scripts\onboard-windows.ps1 -ServerIP 127.0.0.1 -TLD simverse
```

## Documentation & Interactive Splash Page

Build and preview the combined interactive landing page (`landing/`) and compiled Zensical documentation (`docs/`):

```bash
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-docs.txt
.venv\Scripts\python scripts/build_site.py --serve
```

Open `http://127.0.0.1:8088/` for the interactive Cyber-Range splash page and `http://127.0.0.1:8088/docs/` for the full documentation suite.

## License

Licensed under the [Apache License 2.0](LICENSE).

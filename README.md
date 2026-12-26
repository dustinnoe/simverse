# Simverse (`v0.1` Alpha)

**Simverse** is a lightweight, deterministic simulation engine that emulates SaaS APIs, network devices, Linux servers, and Windows endpoints behind a unified custom domain namespace (`*.simverse`) and virtual device subnet (`10.10.0.0/16`). It compiles to a single static Go binary (`simversed`) packaged in a minimal Alpine Docker container—so you can test destructive security automation, incident response playbooks, credentialed scanning, and infrastructure workflows with **zero blast radius**.

## Key Capabilities

- **Dynamic TLS Root CA & Split-DNS (`*.simverse`)**: Auto-generated Root CA (`GET /_admin/ca.pem`) minting leaf certs on-the-fly via TLS SNI + embedded `miekg/dns` server resolving SaaS twins and device A records.
- **SaaS Twins**:
  - **GitHub** (`github.simverse`): repositories, issues, comments, pull requests, merges, collaborators, PAT revocation, and real webhook delivery.
  - **Jira** (`jira.simverse`): projects, issues, comments, workflow transitions, and JQL search.
  - **Slack** (`slack.simverse`): channels, messaging (`chat.postMessage`/`update`/`delete`), user session revocation, and event log.
- **Device & Endpoint Twins (`10.10.0.0/16`)**:
  - **Palo Alto PAN-OS Firewall** (`10.10.0.1` / `fw01.net.simverse`): XML API (`:443`) + mock SSH CLI (`:22`) sharing live candidate/running rule state.
  - **Cisco IOS Switch/Router** (`10.10.0.2` / `sw01.net.simverse`): mock SSH CLI (`:22`) + SNMPv2c responder (`:161`) reflecting live interface admin/oper status.
  - **Linux Server** (`vendor: linux`, e.g., `10.10.0.20` / `web01.prod.simverse`): lightweight Ubuntu/Debian/RHEL SSH host (`:22`) with password & `authorized_keys` auth, `systemctl`, `dpkg`/`rpm`, process kills, user lockouts, and virtual files.
  - **Windows Endpoint** (`vendor: windows`, e.g., `10.10.0.10` / `ws01.corp.simverse`): SMB2/3 + DCE/RPC (`:445`), WMI over DCOM (`:135`/`:49152`), toggleable OpenSSH (`:22`), WinRM (`:5985`/`:5986`), virtual registry/VFS, and on-demand PE/JAR synthesis (requires Docker `NET_ADMIN` or embedded WireGuard).
- **Two-Tier Virtual Networking**:
  - **Tier 1 (Linux / Docker)**: `ip route add local 10.10.0.0/16 dev lo` + `LocalAddr()` dispatch (with automatic localhost port-offset fallback when `NET_ADMIN` is unavailable).
  - **Tier 2 (Windows, macOS & Cloud)**: Embedded `wireguard-go` + gVisor userspace netstack (`:51820/udp`) with downloadable client profile (`GET /_admin/wg-client.conf`).
- **Control Plane (`/_admin` on `:9090` / `admin.simverse`)**: Instant `reset`, YAML/JSON `seed`, per-twin chaos `faults` (latency, HTTP `429`/`500`, L4 drops), named `snapshot`/`rollback`, and persistent `audit` query assertions.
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

- Shipped examples live in `examples/scenarios/` (`default.yaml`, `incident-response.yaml`, `linux-servers.yaml`, `windows-endpoints.yaml`).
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

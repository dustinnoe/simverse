# Getting Started

<div class="sv-banner" markdown="1">
After reading this guide, you will know how to install and start `simversed` using the prebuilt GHCR container image, a standalone GitHub Release binary, or Go source, verify active twins via `/_admin`, load a scenario, and run your first end-to-end test.
</div>

## Option 1: Docker Compose with GHCR Image (Recommended)

Docker Compose runs `simversed` with `CAP_NET_ADMIN`, embedded Split-DNS on `:53`, HTTP on `:80` (mapped to container `:8080`), HTTPS on `:443` (mapped to container `:8443`), `/_admin` on `:9090`, and embedded WireGuard on `:51820/udp`.

Download `docker-compose.release.yml` from the [GitHub Releases](https://github.com/dustinnoe/simverse/releases) page (or clone the repository) and start the container:

```bash
docker compose -f docker-compose.release.yml up -d
```

To build and run directly from a local clone instead:

```bash
docker compose up --build -d
```

Verify the control plane is healthy:

```bash
curl -s http://127.0.0.1:9090/_admin/health
```

Expected output:

```json
{
  "device_twin_count": 2,
  "dialect": "sqlite",
  "saas_twin_count": 3,
  "status": "ok",
  "tld": "simverse",
  "version": "v0.1.0-alpha.1",
  "wireguard_enabled": true
}
```

## Option 2: Prebuilt Binary Archive (No Docker or Go Required)

Download the archive for your OS and architecture from [GitHub Releases](https://github.com/dustinnoe/simverse/releases) (`simverse_<version>_<os>_<arch>.tar.gz` for Linux/macOS or `.zip` for Windows), verify it against `checksums.txt`, and extract it.

For a zero-privilege local run (skipping privileged `:53` DNS and `:51820` WireGuard):

```bash
./simversed -version
./simversed \
  -scenario examples/scenarios/default.yaml \
  -enable-dns=false \
  -enable-wg=false
```

On Windows PowerShell:

```powershell
.\simversed.exe -version
.\simversed.exe `
  -scenario examples\scenarios\default.yaml `
  -enable-dns=false `
  -enable-wg=false
```

!!! info "Alpha Binary & Networking Notes"
    - Pre-release macOS and Windows binaries are not yet code-signed, so Gatekeeper or SmartScreen may prompt on first launch.
    - When running without `CAP_NET_ADMIN`, Simverse automatically exposes Palo Alto, Cisco IOS, and Linux twins on localhost port-offset fallback listeners (`127.0.0.1:22000+`). Inspect the assigned ports with `curl -s http://127.0.0.1:9090/_admin/twins`.
    - The **Windows endpoint twin** (`examples/scenarios/windows-endpoints.yaml`) binds standard Windows ports strictly on dedicated virtual IPs (`10.10.x.y`) and requires Docker (`NET_ADMIN`) or embedded WireGuard.

## Option 3: Build from Source (Go 1.26+)

```bash
git clone https://github.com/dustinnoe/simverse.git
cd simverse
go run ./cmd/simversed \
  -scenario examples/scenarios/default.yaml \
  -enable-dns=false \
  -enable-wg=false
```

## Run Your First End-to-End Test

!!! tip "HTTP Port: Docker Compose vs. Native Binary"
    - **Docker Compose** maps host port **`80`** → container `:8080` (use `http://127.0.0.1`).
    - **Native binary / `go run`** listens directly on **`8080`** (use `http://127.0.0.1:8080`).
    - The `/_admin` control plane is always on **`http://127.0.0.1:9090`** in both modes.

Set a shell variable matching how you started Simverse:

```bash
# Use http://127.0.0.1 for Docker Compose, or http://127.0.0.1:8080 for native binary
SIMVERSE_HTTP="http://127.0.0.1"
```

### 1. Load the Incident Response Scenario

```bash
curl -s -X POST http://127.0.0.1:9090/_admin/seed \
  --data-binary @examples/scenarios/incident-response.yaml
```

### 2. Revoke the Compromised GitHub PAT

Even before configuring Split-DNS, you can target any SaaS twin by setting the `Host` header:

```bash
curl -s -X POST "$SIMVERSE_HTTP/applications/tokens/revoke" \
  -H "Host: github.simverse" \
  -H "Content-Type: application/json" \
  -d '{"id":"tok-leaked-42"}'
```

### 3. Transition Jira Ticket `SEC-404`

```bash
curl -s -i -X POST "$SIMVERSE_HTTP/rest/api/3/issue/SEC-404/transitions" \
  -H "Host: jira.simverse" \
  -H "Content-Type: application/json" \
  -d '{"transition":{"name":"In Progress"}}'
```

### 4. Assert Against `/_admin/audit` and Reset

```bash
curl -s "http://127.0.0.1:9090/_admin/audit?limit=10"
curl -s -X POST http://127.0.0.1:9090/_admin/reset
```

## Next Steps

- Onboard your Windows or Linux workstation for transparent `*.simverse` DNS + HTTPS + `10.10.0.0/16` WireGuard access in [Host Onboarding](host-onboarding.md).
- Explore the full architecture in [Architecture & Core Concepts](architecture.md).

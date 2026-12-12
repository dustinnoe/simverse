# Getting Started

<div class="sv-banner" markdown="1">
After reading this guide, you will know how to start `simversed` via Docker Compose or native Go, verify active twins via `/_admin`, load a scenario, and test your first SaaS and network device mutations.
</div>

## Option 1: Docker Compose (Recommended)

Docker Compose runs `simversed` with `CAP_NET_ADMIN`, embedded Split-DNS on `:53`, HTTPS on `:443`, `/_admin` on `:9090`, and embedded WireGuard on `:51820/udp`.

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
  "wireguard_enabled": true
}
```

## Option 2: Native Go Binary (No Docker Required)

For rapid local iteration without elevated privileges (skipping privileged `:53` DNS and `:51820` WireGuard):

```bash
go run ./cmd/simversed \
  -scenario scenarios/default.yaml \
  -enable-dns=false \
  -enable-wg=false
```

When running without `CAP_NET_ADMIN`, Simverse automatically exposes every network device on localhost port-offset fallback listeners (`127.0.0.1:22000+`). Inspect the active endpoints:

```bash
curl -s http://127.0.0.1:9090/_admin/twins
```

## Run Your First End-to-End Test

### 1. Load the Incident Response Scenario

```bash
curl -s -X POST http://127.0.0.1:9090/_admin/seed \
  --data-binary @scenarios/incident-response.yaml
```

### 2. Revoke the Compromised GitHub PAT

Even before configuring Split-DNS, you can target any SaaS twin by setting the `Host` header against `:8080`:

```bash
curl -s -X POST http://127.0.0.1:8080/applications/tokens/revoke \
  -H "Host: github.simverse" \
  -H "Content-Type: application/json" \
  -d '{"id":"tok-leaked-42"}'
```

### 3. Transition Jira Ticket `SEC-404`

```bash
curl -s -i -X POST http://127.0.0.1:8080/rest/api/3/issue/SEC-404/transitions \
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

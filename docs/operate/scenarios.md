# Scenarios & Seeding

<div class="sv-banner" markdown="1">
Scenarios are declarative YAML or JSON documents that hydrate every SaaS twin, network device twin, and optional fault rule in a single atomic operation—either at startup (`SIMVERSE_SCENARIO`) or dynamically at test time via `POST /_admin/seed`.
</div>

## Scenario Structure

```yaml
name: incident-response-leaked-pat
description: Compromised CI token and active C2 beaconing scenario.
reset_first: true

saas:
  github:
    repos:
      - owner: acme
        name: payments-api
        collaborators: [alice, svc-build-compromised]
    tokens:
      - id: tok-leaked-42
        owner: svc-build-compromised
        token: ghp_sim_LEAKED_SECRET_424242

  jira:
    projects:
      - key: SEC
        name: Security Incident Response
    issues:
      - key: SEC-404
        summary: "P1: Compromised PAT and C2 egress to 198.51.100.44"
        priority: Critical
        status: To Do

  slack:
    channels:
      - id: C00000001
        name: secops

devices:
  - id: fw01
    vendor: paloalto
    ip: 10.10.0.1
    hostname: fw01.net.simverse
    config:
      rules:
        - name: allow-outbound-all
          from: trust
          to: untrust
          source: 10.10.0.0/16
          destination: any
          action: allow

faults:
  - twin: jira
    latency_ms: 50
```

## Loading Scenarios

### At Startup
```bash
SIMVERSE_SCENARIO=/etc/simverse/scenarios/examples/incident-response.yaml simversed
```

### Dynamically During Test Suites
```bash
curl -s -X POST http://127.0.0.1:9090/_admin/seed \
  --data-binary @examples/scenarios/incident-response.yaml
```

Setting `reset_first: true` resets persisted state on currently registered twins and clears active faults before applying seed records. To also manage topology dynamically when switching scenarios:

- Set **`prune_devices: true`** to cleanly unload any currently registered device twin not listed under `devices`.
- Specify **`remove_devices: [ws01, ws02]`** to unload specific device IDs cleanly as part of a scenario payload.
- Changing a device's `vendor`, `ip`, or `hostname` for an existing `id` automatically unloads the prior instance and replaces it cleanly.

## Included Example Scenarios

- `examples/scenarios/default.yaml` — Baseline lab with GitHub repos, Jira projects, Slack channels, `fw01` (`10.10.0.1`), and `sw01` (`10.10.0.2`).
- `examples/scenarios/incident-response.yaml` — Ready-to-run SOAR containment drill with a leaked GitHub PAT, P1 Jira incident `SEC-404`, and active firewall/switch targets.
- `examples/scenarios/linux-servers.yaml` — Two lightweight stateful Linux servers (`web01` Ubuntu 24.04 and `db01` RHEL 9) alongside `fw01` and `sw01` (works with both dedicated virtual IPs and localhost fallback ports).
- `examples/scenarios/windows-endpoints.yaml` — Two dedicated-IP Windows workstations (`ws01` Windows 10 with OpenSSH + SMB + WinRM and `ws02` hardened Windows 11 with SMB signing required and OpenSSH uninstalled) alongside `fw01` and `sw01` (requires Docker `NET_ADMIN` or embedded WireGuard).

Place your own custom scenarios in the gitignored `scenarios/` directory at the repository root (mounted into Docker at `/etc/simverse/scenarios/local/`).

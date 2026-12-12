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
SIMVERSE_SCENARIO=/etc/simverse/scenarios/incident-response.yaml simversed
```

### Dynamically During Test Suites
```bash
curl -s -X POST http://127.0.0.1:9090/_admin/seed \
  --data-binary @scenarios/incident-response.yaml
```

Setting `reset_first: true` guarantees a clean slate before applying seed records.

## Included Scenarios

- `scenarios/default.yaml` — Baseline lab with GitHub repos, Jira projects, Slack channels, `fw01` (`10.10.0.1`), and `sw01` (`10.10.0.2`).
- `scenarios/incident-response.yaml` — Ready-to-run SOAR containment drill with a leaked GitHub PAT, P1 Jira incident `SEC-404`, and active firewall/switch targets.

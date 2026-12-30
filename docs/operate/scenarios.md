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
- `examples/scenarios/enterprise-network.yaml` — Multi-hop 5-subnet routed enterprise topology (`dmz`, `corp-lan`, `prod-app`, `prod-db`, `branch-west`) with edge and DC firewalls, core/HQ/DC/WAN/branch routers, a backup WAN failover link, an L2 switch on every subnet, and toggleable per-link latency (requires Direct Local TUN or Embedded WireGuard).
- `examples/scenarios/full-enterprise-range.yaml` — Full-spectrum enterprise lab exercising all new device and control-plane classes together: IoT (`axis_camera`, `mqtt_gateway`), OT/ICS (`siemens_s7_1500`), macOS (`macos_sequoia`), BMC (`dell_idrac9`), Printer (`hp_laserjet`), Facility (`apc_ups`, `asterisk_pbx`), Databases (`postgres`, `redis`), Active Directory DC (`windows_ad_2022`), NetServices (`mail_server`, `web_proxy`, `radius_aaa`), Compute (`kubernetes`, `vmware_vcenter`), Storage (`minio_s3`, `veeam_backup`), WebApp (`jenkins_ci`), and Cloud/SecOps planes (`aws`, `siem`, `edr`, `servicenow`, `vault`, `threatintel`).

## Multi-Hop Routed Scenarios (`network:`)

Scenarios without a `network:` block continue to run on a flat subnet. Add a top-level `network:` block to define ingress, subnets, L2/L3 switches, point-to-point transit links, optional static routes, and latency controls:

```yaml
network:
  latency:
    enabled: true        # Set false (or toggle via /_admin/network/latency) for zero-delay fast runs
    scale: 1.0
  ingress:
    device: fw-edge01
    interface: ethernet1/1
    ip: 10.10.254.1/24
  routing:
    mode: auto           # "auto" (Dijkstra shortest-path by link cost) or "static"
  transit_pool: 10.10.250.0/24  # Optional: auto-carves /30s for links that omit explicit IPs
  subnets:
    - id: prod-db
      cidr: 10.10.40.0/24
      gateway: { device: rtr-dc01, interface: GigabitEthernet0/0/2, ip: 10.10.40.1 }
      switch:  { device: sw-db01, uplink_port: Ethernet1/1, latency_ms: 0.2 }
  links:
    - id: edge-to-core
      cidr: 10.10.250.0/30
      a: { device: fw-edge01, interface: ethernet1/2, ip: 10.10.250.1 }
      b: { device: rtr-core01, interface: GigabitEthernet0/0/0, ip: 10.10.250.2 }
      latency_ms: 1.0
      cost: 10
```

Devices in `devices:` can also declare optional `role` (`firewall`, `router`, `switch_l2`, `switch_l3`, `host`), `subnet`, and `switch_port` fields. For Palo Alto, Cisco IOS, and Fortinet twins that do not specify custom `config.interfaces`, the scenario loader automatically populates their CLI and SNMP interface lists from the compiled topology. See [Virtual Networking](virtual-networking.md) and [Control Plane](control-plane.md) for runtime latency toggles, link failover, and trace inspection.

Place your own custom scenarios in the gitignored `scenarios/` directory at the repository root (mounted into Docker at `/etc/simverse/scenarios/local/`).

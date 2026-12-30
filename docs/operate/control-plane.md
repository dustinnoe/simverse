# Control Plane (`/_admin`) & Audit Assertions

<div class="sv-banner" markdown="1">
The Control Plane is exposed on `:9090` (and over HTTPS at `https://admin.simverse`) so test harnesses and CI pipelines can orchestrate scenarios, inject faults, snapshot/rollback state, and assert on exact requests made by the software under test.
</div>

## Endpoint Reference

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/_admin/health` | Health status, active TLD, SQL dialect, twin counts, WireGuard/TUN status, and `topology_active` flag |
| `GET` | `/_admin/twins` | Lists all registered SaaS hostnames, device IPs, hostnames, active ports, and localhost fallback ports |
| `GET` | `/_admin/twins/devices` | Lists all registered device twins |
| `POST` | `/_admin/twins/devices` | Dynamically loads a new device twin from JSON/YAML (`?replace=true` replaces an existing ID) |
| `DELETE` | `/_admin/twins/devices` | Bulk-unloads device twins via JSON `{"ids": [...]}` or `?vendor=...` or `?all=true` (`?purge_audit=true` optional) |
| `GET` | `/_admin/twins/devices/{id}` | Inspects a single registered device twin by ID |
| `PUT` | `/_admin/twins/devices/{id}` | Idempotently loads or replaces a device twin by ID |
| `DELETE` | `/_admin/twins/devices/{id}` | Cleanly unloads a device twin, tearing down all listeners, active connections, routes/WireGuard IP, DNS entry, TLS cert cache, fault rules, and persisted state (`?purge_audit=true` also wipes its audit logs) |
| `GET` | `/_admin/twins/saas` | Lists all registered SaaS twins |
| `POST` | `/_admin/twins/saas` | Dynamically loads any of the 50 built-in SaaS or Cloud/SecOps twins (e.g., `github`, `okta`, `aws`, `siem`, `servicenow`; `?replace=true` optional) |
| `GET` | `/_admin/twins/saas/{name}` | Inspects a single registered SaaS twin |
| `DELETE` | `/_admin/twins/saas/{name}` | Cleanly unloads a SaaS twin, removing its DNS/HTTP routes, TLS cert cache, fault rules, and persisted state (`?purge_audit=true` optional) |
| `POST` | `/_admin/reset` | Resets all SaaS and Device twins back to baseline, clears active faults, and restores baseline topology link/latency overrides (`?clear_audit=true` and `?clear_events=true` optional) |
| `POST` | `/_admin/seed` | Applies a YAML or JSON scenario payload from the request body (supports `network`, `prune_devices`, and `remove_devices`) |
| `GET` | `/_admin/network` | Returns the active multi-hop virtual network topology, subnets, transit links, nodes, and per-router FIBs |
| `DELETE` | `/_admin/network` | Clears the active routed topology and returns to flat networking mode |
| `GET` | `/_admin/network/latency` | Returns current topology latency settings (`enabled`, `scale`, `default_hop_ms`) |
| `POST` / `PATCH` | `/_admin/network/latency` | Updates live topology latency settings (for example `{"enabled": false}` for zero-latency fast runs) |
| `POST` / `PATCH` | `/_admin/network/links/{id}` | Updates a transit link live (`up`, `latency_ms`, `jitter_ms`, `loss_pct`, `cost`) and recomputes shortest-path routes |
| `GET` | `/_admin/network/trace` | Computes the hop-by-hop L3 route and estimated RTT (`?dst=<ip-or-host>&src=<optional-ip-or-host>`) |
| `GET` | `/_admin/faults` | Lists all active fault injection rules |
| `POST` | `/_admin/faults` | Adds or replaces a fault rule for a twin/device |
| `DELETE` | `/_admin/faults` | Clears fault rules (optional `?twin=...&path_prefix=...` filters) |
| `GET` | `/_admin/snapshot` | Lists saved state snapshots |
| `POST` | `/_admin/snapshot` | Captures an atomic snapshot (`{"name": "pre-attack"}` or `?name=...`) |
| `POST` | `/_admin/rollback` | Restores all twin tables atomically from a named snapshot and reconciles device listeners |
| `GET` | `/_admin/audit` | Queries recorded requests (`?twin=`, `?method=`, `?protocol=`, `?path=`, `?limit=`) |
| `DELETE` | `/_admin/audit` | Clears recorded audit entries |
| `GET` | `/_admin/events` | Queries live cross-twin `TelemetryBus` events (`?source=`, `?category=`, `?severity=`, `?limit=`) |
| `POST` | `/_admin/events` | Publishes a synthetic `TelemetryEvent` onto the bus (delivered to live subscribers such as the SIEM twin) |
| `DELETE` | `/_admin/events` | Clears buffered telemetry events |
| `GET` | `/_admin/ca.pem` | Downloads the auto-generated Root CA certificate in PEM format |
| `GET` | `/_admin/wg-client.conf` | Downloads the WireGuard client profile for `10.10.0.0/16` |

## Dynamic Load & Unload of Systems

Add or remove simulated systems while `simversed` is running without restarting the daemon or disrupting existing WireGuard sessions:

```bash
# Dynamically load a Linux host at 10.10.0.30
curl -s -X POST http://127.0.0.1:9090/_admin/twins/devices \
  -H "Content-Type: application/json" \
  -d '{"id":"app01","vendor":"linux","ip":"10.10.0.30","hostname":"app01.net.simverse"}'

# Cleanly unload app01 (closes active sockets, strips IP from WireGuard/Tier 1, returns NXDOMAIN, purges state & faults)
curl -s -X DELETE "http://127.0.0.1:9090/_admin/twins/devices/app01"

# Unload and also wipe its historical audit logs
curl -s -X DELETE "http://127.0.0.1:9090/_admin/twins/devices/app01?purge_audit=true"
```

Device IPs must belong to `SIMVERSE_DEVICE_CIDR` and cannot collide with another registered twin or the reserved WireGuard tunnel endpoints (`10.10.254.1` and `10.10.254.2` for the default `/16`).

## Asserting Against `/_admin/audit`

Every HTTP, HTTPS, SSH, SNMP, SMB, WinRM, DCOM, and custom TCP/UDP/HTTP protocol interaction with any twin is persisted in `audit_logs` with redacted `Authorization` headers, timing (`duration_ms`), status code, and any fault rule applied.

```bash
# Verify your SOAR playbook called GitHub token revocation and succeeded
curl -s "http://127.0.0.1:9090/_admin/audit?twin=github&method=POST&path=revoke"
```

```json
{
  "count": 1,
  "entries": [
    {
      "id": "019...",
      "protocol": "https",
      "twin": "github",
      "method": "POST",
      "host": "github.simverse",
      "path": "/applications/tokens/revoke",
      "status_code": 200,
      "duration_ms": 4,
      "created_at": "2026-12-12T16:40:00Z"
    }
  ]
}
```

## Live Cross-Twin Telemetry (`/_admin/events`)

In addition to request-level `/_admin/audit` logs, Simverse maintains a shared in-process `TelemetryBus` (`internal/core/telemetry.go`). Twins implementing `core.TelemetryAware` publish structured `TelemetryEvent` records on significant operational or security mutations—such as Modbus coil writes, MQTT publishes, Redis `FLUSHALL`, Active Directory account lockouts, Veeam immutable restore-point tamper attempts, Vault secret revocations, or EDR host containment.

Events published to the bus are simultaneously buffered for `/_admin/events` queries and fanned out to live subscribers such as the built-in [SIEM twin](../twins/siem.md), which automatically indexes every event for SPL search.

```bash
# Query recent ICS or database telemetry events
curl -s "http://127.0.0.1:9090/_admin/events?category=database&limit=10"

# Inject a synthetic telemetry event into the bus (and live SIEM subscribers)
curl -s -X POST http://127.0.0.1:9090/_admin/events \
  -H "Content-Type: application/json" \
  -d '{"source":"plc01","category":"ics","severity":"warn","protocol":"modbus","message":"coil 1 forced ON"}'
```

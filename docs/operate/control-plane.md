# Control Plane (`/_admin`) & Audit Assertions

<div class="sv-banner" markdown="1">
The Control Plane is exposed on `:9090` (and over HTTPS at `https://admin.simverse`) so test harnesses and CI pipelines can orchestrate scenarios, inject faults, snapshot/rollback state, and assert on exact requests made by the software under test.
</div>

## Endpoint Reference

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/_admin/health` | Health status, active TLD, SQL dialect, twin counts, and WireGuard status |
| `GET` | `/_admin/twins` | Lists all registered SaaS hostnames, device IPs, hostnames, and localhost fallback ports |
| `POST` | `/_admin/reset` | Resets all SaaS and Device twins back to baseline and clears active faults (`?clear_audit=true` also wipes audit logs) |
| `POST` | `/_admin/seed` | Applies a YAML or JSON scenario payload from the request body |
| `GET` | `/_admin/faults` | Lists all active fault injection rules |
| `POST` | `/_admin/faults` | Adds or replaces a fault rule for a twin/device |
| `DELETE` | `/_admin/faults` | Clears fault rules (optional `?twin=...&path_prefix=...` filters) |
| `GET` | `/_admin/snapshot` | Lists saved state snapshots |
| `POST` | `/_admin/snapshot` | Captures an atomic snapshot (`{"name": "pre-attack"}` or `?name=...`) |
| `POST` | `/_admin/rollback` | Restores all twin tables atomically from a named snapshot |
| `GET` | `/_admin/audit` | Queries recorded requests (`?twin=`, `?method=`, `?protocol=`, `?path=`, `?limit=`) |
| `DELETE` | `/_admin/audit` | Clears recorded audit entries |
| `GET` | `/_admin/ca.pem` | Downloads the auto-generated Root CA certificate in PEM format |
| `GET` | `/_admin/wg-client.conf` | Downloads the WireGuard client profile for `10.10.0.0/16` |

## Asserting Against `/_admin/audit`

Every HTTP, HTTPS, SSH, and SNMP interaction with any twin is persisted in `audit_logs` with redacted `Authorization` headers, timing (`duration_ms`), status code, and any fault rule applied.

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

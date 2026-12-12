# Fault Injection & Chaos Testing

<div class="sv-banner" markdown="1">
Verify that your security playbooks and automation pipelines handle API rate limits, transient 5xx outages, high latency, and dropped firewall SSH connections gracefully—without waiting for real-world outages.
</div>

## Fault Rule Fields

Send a JSON payload to `POST /_admin/faults`:

```json
{
  "twin": "jira",
  "path_prefix": "/rest/api/3/search",
  "latency_ms": 250,
  "jitter_ms": 100,
  "http_status": 429,
  "http_body": "{\"error\":\"rate limit exceeded\"}",
  "drop_packet": false,
  "probability": 1.0
}
```

| Field | Scope | Behavior |
| :--- | :--- | :--- |
| `twin` | Required | Target SaaS name (`github`, `jira`, `slack`), device ID (`fw01`, `sw01`), or `*` for global |
| `path_prefix` | Optional (HTTP) | Restricts the rule to requests matching this path prefix |
| `latency_ms` | HTTP & L4 | Fixed delay in milliseconds before responding |
| `jitter_ms` | HTTP & L4 | Random extra delay in `[0, jitter_ms]` ms |
| `http_status` | HTTP | Short-circuits the twin handler and returns this HTTP status code with `X-Simverse-Fault` header |
| `http_body` | HTTP | Custom response body (defaults to structured JSON error) |
| `drop_packet` | HTTP & L4 | Abruptly closes/hijacks the TCP connection or drops the SNMP UDP packet |
| `probability` | `0.0` – `1.0` | Chance of firing per request (`0` or `1.0` means always) |

## Common Chaos Recipes

### Simulate Jira `429 Too Many Requests`
```bash
curl -s -X POST http://127.0.0.1:9090/_admin/faults \
  -d '{"twin":"jira","http_status":429,"latency_ms":120}'
```

### Simulate Intermittent Palo Alto SSH Drops (50%)
```bash
curl -s -X POST http://127.0.0.1:9090/_admin/faults \
  -d '{"twin":"fw01","drop_packet":true,"probability":0.5}'
```

### Clear All Faults
```bash
curl -s -X DELETE http://127.0.0.1:9090/_admin/faults
```

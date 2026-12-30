# EDR / XDR Endpoint Security Twin (`edr`)

<div class="sv-banner" markdown="1">
The EDR / XDR SaaS twin (`internal/twins/saas/edr`) emulates a CrowdStrike Falcon-style endpoint security control plane, including OAuth 2.0 client-credentials token issuance, Falcon Query Language (FQL) host and detection filtering, persistent host network containment with live `TelemetryBus` security events, detection triage workflows, custom IOC management, and stateful Real-Time Response (RTR) command execution.
</div>

<span class="sv-pill">Twin Name: `edr`</span> <span class="sv-pill">Hostnames: `edr.simverse`, `falcon.simverse`, `api.crowdstrike.simverse`</span> <span class="sv-pill">Telemetry: `category: "security"`</span>

All API responses use the CrowdStrike Falcon envelope (`meta`, `resources`, `errors`), and all mutations—including minted OAuth tokens, host containment states, detection triage updates, IOC rules, and RTR session command logs—persist in the unified Simverse store under the `edr` namespace.

## Authentication

All API endpoints except `/`, `/health`, `/oauth2/token`, and `/oauth2/revoke` require an OAuth 2.0 Bearer token in the `Authorization` header:

```text
Authorization: Bearer <access_token>
```

Requests with a missing header, wrong scheme (such as `Basic` or `Token`), unknown token, expired token, or revoked token return HTTP `401 Unauthorized` with the Falcon error envelope:

```json
{
  "meta": {
    "query_time": 0.00012,
    "powered_by": "simverse-falcon",
    "trace_id": "0195f8a2-..."
  },
  "errors": [
    {
      "code": 401,
      "message": "access denied, authorization failed"
    }
  ]
}
```

### OAuth 2.0 Token Exchange (`POST /oauth2/token`)

Send `client_id` and `client_secret` using `application/x-www-form-urlencoded` (matching CrowdStrike Falcon's token endpoint; `grant_type=client_credentials` is optional, and HTTP Basic Auth or JSON bodies are also accepted). Minted tokens are stored persistently in the twin repository and remain valid across restarts until revoked via `POST /oauth2/revoke` or cleared via `Reset`.

### Built-in Default Credentials

| Credential Type | Default Value | Usage |
| :--- | :--- | :--- |
| Pre-authorized Bearer Token | `simverse-edr-token` | `Authorization: Bearer simverse-edr-token` |
| OAuth 2.0 Client ID | `simverse-edr-client` | `POST /oauth2/token` (`client_id`) |
| OAuth 2.0 Client Secret | `simverse-edr-secret` | `POST /oauth2/token` (`client_secret`) |

Additional Bearer tokens and OAuth 2.0 clients can be seeded under `saas.edr.tokens`, `saas.edr.oauth_clients`, `saas.edr.credentials`, or `saas.edr.auth`.

## Supported Endpoints

Query endpoints accept Falcon Query Language (FQL) `?filter=` expressions supporting exact and wildcard matches (`hostname:'ws*'`), negation (`status:!'contained'`), numeric comparisons (`max_severity:>=80`), list membership (`platform_name:['Windows','Linux']`), logical AND (`+`), logical OR (`,`), and parentheses, alongside `offset`, `limit`, and `sort`.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health check (`{"status":"ok","service":"edr"}`) |
| `POST` | `/oauth2/token` | Exchange `client_id` + `client_secret` for a persistent Bearer `access_token` |
| `POST` | `/oauth2/revoke` | Revoke a Bearer access token using OAuth client credentials |
| `GET` | `/devices/queries/devices/v1` | Query managed host `device_id`s with FQL (`filter`, `offset`, `limit`, `sort`); excludes hidden hosts unless `hidden` is filtered |
| `GET` | `/devices/queries/devices-hidden/v1` | Query hidden host `device_id`s |
| `GET`, `POST` | `/devices/entities/devices/v2` | Retrieve full host records via `?ids=...` or JSON body `{"ids": [...]}` |
| `POST` | `/devices/entities/devices-actions/v2` | Execute `?action_name=contain\|lift_containment\|hide_host\|unhide_host` on `{"ids": [...]}`; updates persistent host `status` (`contained` / `normal`) and emits `category: "security"` telemetry (`202 Accepted`) |
| `GET` | `/detects/queries/detects/v1` | Query detection IDs with FQL (`status`, `max_severity`, `device.hostname`, `behaviors.technique_id`) and free-text `?q=` |
| `POST` | `/detects/entities/summaries/GET/v1` | Fetch full detection summaries for `{"ids": [...]}` with live embedded host containment status |
| `PATCH` | `/detects/entities/detects/v2` | Update detection `status`, `assigned_to_uuid`, `comment`, and `show_in_ui`; emits `category: "security"` telemetry |
| `GET` | `/iocs/queries/indicators/v1` | Query custom IOC IDs with FQL or `type`, `value`, `action` query parameters |
| `GET`, `POST`, `PATCH`, `DELETE` | `/iocs/entities/indicators/v1` | Read, create (`201`), update, or delete custom `sha256`, `ipv4`, `domain`, `md5`, and `ipv6` indicators with `action`: `prevent`, `detect`, `no_action`, `allow`, or `prevent_no_ui` |
| `POST`, `GET`, `DELETE` | `/real-time-response/entities/sessions/v1` | Start a persistent RTR session on `device_id` (`201`), inspect sessions and their persisted command logs (`GET`), or close a session (`DELETE`) |
| `POST`, `GET` | `/real-time-response/entities/active-responder-command/v1` | Execute simulated RTR commands (`ps`, `ls`, `netstat`, `kill`, `rm`, `pwd`, `whoami`) against a session and persist responses in the session log; retrieve command output by `?cloud_request_id=` |

!!! info "Stateful Real-Time Response & Telemetry"
    RTR commands operate against each endpoint's persisted runtime state: running `kill <pid>` removes that process from subsequent `ps` output, `rm <path>` removes that file from subsequent `ls` output, and `netstat` reflects whether the host is currently network-contained. Host containment actions, detection updates, IOC changes, and RTR commands emit `core.TelemetryEvent` messages with `source: "edr"` and `category: "security"` onto the Simverse `TelemetryBus`.

## Examples

```bash
# 1. Mint a persistent OAuth 2.0 Bearer access token
curl --cacert simverse-ca.pem -X POST https://api.crowdstrike.simverse/oauth2/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=simverse-edr-client&client_secret=simverse-edr-secret"

# 2. Query Windows hosts matching hostname 'ws01'
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer simverse-edr-token" \
  --data-urlencode "filter=hostname:'ws01'+platform_name:'Windows'" \
  https://api.crowdstrike.simverse/devices/queries/devices/v1

# 3. Network-contain host aid-ws01 (sets status to "contained" and emits security telemetry)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-edr-token" \
  -H "Content-Type: application/json" \
  -d '{"ids":["aid-ws01"]}' \
  "https://api.crowdstrike.simverse/devices/entities/devices-actions/v2?action_name=contain"

# 4. Triage a detection as true_positive and assign an analyst
curl --cacert simverse-ca.pem -X PATCH \
  -H "Authorization: Bearer simverse-edr-token" \
  -H "Content-Type: application/json" \
  -d '{
    "ids": ["ldt:aid-ws01:100001"],
    "status": "true_positive",
    "assigned_to_uuid": "soc-analyst-01",
    "comment": "Confirmed encoded PowerShell credential dump; host isolated.",
    "show_in_ui": true
  }' \
  https://api.crowdstrike.simverse/detects/entities/detects/v2

# 5. Block a malicious C2 IP address via custom IOC management
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-edr-token" \
  -H "Content-Type: application/json" \
  -d '{
    "indicators": [
      {
        "type": "ipv4",
        "value": "198.51.100.99",
        "action": "prevent",
        "severity": "critical",
        "description": "Active adversary C2 endpoint"
      }
    ]
  }' \
  https://api.crowdstrike.simverse/iocs/entities/indicators/v1

# 6. Open a Real-Time Response (RTR) session and list running processes
SESSION_ID=$(curl -s --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-edr-token" \
  -H "Content-Type: application/json" \
  -d '{"device_id":"aid-ws01"}' \
  https://api.crowdstrike.simverse/real-time-response/entities/sessions/v1 | jq -r '.resources[0].session_id')

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-edr-token" \
  -H "Content-Type: application/json" \
  -d "{\"session_id\":\"${SESSION_ID}\",\"device_id\":\"aid-ws01\",\"base_command\":\"ps\",\"command_string\":\"ps\"}" \
  https://api.crowdstrike.simverse/real-time-response/entities/active-responder-command/v1
```

## Minimal Twin & Scenario Configuration

To start with the built-in baseline fleet (`aid-ws01` Windows workstation, `aid-srv01` Ubuntu server, `aid-mac01` macOS workstation), two initial detections, two baseline IOCs, and default credentials:

```yaml
saas:
  edr: {}
```

Supported seed keys under `saas.edr`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `devices[]` (or `hosts[]`, with optional `processes[]` and `files[]` for RTR), `detections[]` (or `detects[]`), `indicators[]` (or `iocs[]`), and `rtr_sessions[]`.

```yaml
saas:
  edr:
    auth:
      tokens:
        - id: tok-soar-edr
          token: acme-soar-edr-token
          owner: soar-automation
      oauth_clients:
        - client_id: acme-falcon-soar
          client_secret: acme-falcon-secret
          owner: soar-automation
    devices:
      - device_id: aid-ws01
        hostname: ws01
        platform_name: Windows
        os_version: Windows 11 Enterprise
        local_ip: 10.42.10.21
        status: normal
        site_name: HQ-Office
        tags:
          - SensorGroupingTags/Finance
      - device_id: aid-srv01
        hostname: srv01
        platform_name: Linux
        os_version: Ubuntu 24.04 LTS
        local_ip: 10.42.20.10
        status: normal
        site_name: US-East-DC
    detections:
      - detection_id: ldt:aid-ws01:50001
        device_id: aid-ws01
        status: new
        max_severity: 90
        max_confidence: 95
        behaviors:
          - filename: powershell.exe
            filepath: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
            cmdline: powershell.exe -nop -w hidden -enc JABj...
            user_name: jdoe
            tactic: Credential Access
            tactic_id: TA0006
            technique: LSASS Memory
            technique_id: T1003.001
            severity: 90
            confidence: 95
    indicators:
      - id: ioc-c2-ip-1
        type: ipv4
        value: 198.51.100.99
        action: detect
        severity: high
        description: Suspected C2 infrastructure
```

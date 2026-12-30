# SIEM & Log Analytics Twin (`siem`)

<div class="sv-banner" markdown="1">
The SIEM & Log Analytics SaaS twin (`internal/twins/saas/siem`) emulates a **Splunk Enterprise** control plane—combining the **HTTP Event Collector (HEC)** ingestion API, **SPL Search Jobs & Export API**, **Saved Searches / Detection Rules**, a **SIEM REST API** (`/api/v1/*`), and **live cross-twin `TelemetryBus` ingestion** into the `simverse` index.
</div>

<span class="sv-pill">Hostnames: `siem.simverse`, `splunk.simverse`, `hec.splunk.simverse`</span>
<span class="sv-pill">Interfaces: `core.SaaSTwin` &middot; `core.TelemetryAware` &middot; `core.ClosableTwin`</span>

Security Information and Event Management (SIEM) platforms aggregate logs from firewalls, identity providers, endpoints, and applications into searchable indexes, then run detection rules to raise alerts for SOC analysts and SOAR playbooks. In Simverse, the `siem` twin subscribes directly to the shared in-process `core.TelemetryBus`, so events emitted by device and SaaS twins appear automatically in the `simverse` index alongside events pushed over Splunk HEC.

## Architecture & Live Telemetry Ingestion

```mermaid
flowchart LR
    Devices["Device & SaaS Twins"] -->|"Publish(TelemetryEvent)"| Bus["core.TelemetryBus"]
    Clients["Log Forwarders / Agents"] -->|"POST /services/collector/*"| HEC["Splunk HEC (:443)"]
    Bus -->|"Auto-ingest (index=simverse)"| Store["SIEM Store (siem)"]
    HEC -->|"Persist (index=main or custom)"| Store
    Store -->|"Evaluate enabled rules"| Rules["Saved Searches / Detection Rules"]
    Rules -->|"Match"| Alerts["/api/v1/alerts (open -> ack -> closed)"]
    SOC["Analysts / SOAR"] -->|"SPL Search & REST API"| Store
```

When the Simverse registry attaches a `TelemetryBus` via `SetTelemetryBus(bus)`:

1. Any previous bus subscription is unsubscribed cleanly before subscribing to the new bus.
2. Every `core.TelemetryEvent` published by another twin is automatically stored in index `simverse` with `sourcetype=simverse:<category>`, `source=<event.Source>`, `host=<host or source>`, `severity=<event.Severity>`, and `_raw=<event.Message>`.
3. All enabled Saved Searches / Detection Rules are evaluated synchronously against each ingested event (whether it arrived over HEC or the `TelemetryBus`). Matching events automatically create persisted `open` alerts.
4. When the twin is unloaded, `Close(ctx)` cleanly unsubscribes from the `TelemetryBus`.

## Authentication

The `siem` twin enforces strict separation between **HEC ingestion credentials** and **Management / Search / REST credentials**, matching Splunk's production security boundaries.

### Splunk HEC (`/services/collector*`)

- `GET /services/collector/health` is unauthenticated and returns `{"text":"HEC is healthy","code":17}`.
- `POST /services/collector/event` and `POST /services/collector/raw` require the Splunk HEC header scheme:

```text
Authorization: Splunk <hec_token>
```

Missing credentials return HTTP `401 Unauthorized` (`{"text":"Token is required","code":2}`). Wrong schemes (such as `Bearer` or `Basic`) or unknown/revoked HEC tokens return HTTP `403 Forbidden` (`{"text":"Invalid token","code":4}`).

### Management, Search & REST APIs (`/services/search*`, `/services/saved*`, `/api/v1/*`)

Management, Search, Saved Search, and `/api/v1/*` routes accept either:

1. **HTTP Basic Auth**:
   ```text
   Authorization: Basic <base64(username:password)>
   ```
2. **Bearer Token**:
   ```text
   Authorization: Bearer <token>
   ```

Unauthenticated requests, invalid credentials, or HEC tokens presented to management routes return HTTP `401 Unauthorized` with `WWW-Authenticate: Basic realm="/splunk"`. Splunk `/services/*` routes return Splunk's `{"messages":[{"type":"WARN","text":"call not properly authenticated"}]}` envelope; `/api/v1/*` routes return `{"error":"unauthorized","message":"call not properly authenticated"}`.

### Built-in Default Credentials

| Credential Type | Default Value | Usage |
| :--- | :--- | :--- |
| Splunk HEC Token | `simverse-hec-token` | `Authorization: Splunk simverse-hec-token` on `/services/collector/*` |
| Management Bearer Token | `simverse-siem-token` | `Authorization: Bearer simverse-siem-token` on `/services/search/*`, `/services/saved/*`, `/api/v1/*` |
| Management HTTP Basic | `admin` / `simverse` | `curl -u admin:simverse ...` on `/services/search/*`, `/services/saved/*`, `/api/v1/*` |

Custom credentials can be seeded under `saas.siem.hec_tokens`, `saas.siem.hec_token`, `saas.siem.tokens` (Bearer), `saas.siem.users` / `saas.siem.basic_auth` (Basic), `saas.siem.credentials`, or nested under `saas.siem.auth`.

## Supported Endpoints

| Method | Path | Auth | Behavior |
| :--- | :--- | :--- | :--- |
| `GET` | `/`, `/health` | None | Twin health check (`{"status":"ok","service":"siem","name":"siem"}`) |
| `GET` | `/services/collector/health` | None | Splunk HEC health probe (`{"text":"HEC is healthy","code":17}`) |
| `POST` | `/services/collector/event` | HEC (`Splunk`) | Ingest a single JSON event, newline-delimited (NDJSON) batch, or concatenated JSON events; evaluates active detection rules |
| `POST` | `/services/collector/raw` | HEC (`Splunk`) | Ingest raw newline-separated log lines with optional `?index=`, `?source=`, `?sourcetype=`, `?host=`, `?severity=`, `?category=` metadata |
| `GET`, `POST` | `/services/search/jobs` | Basic / Bearer | List persisted search jobs or dispatch a new SPL search job (`201 Created` with `sid`) |
| `GET`, `DELETE` | `/services/search/jobs/{sid}` | Basic / Bearer | Inspect search job status (`dispatchState`, `isDone`, `eventCount`, `resultCount`, `scanCount`) or delete a job |
| `GET` | `/services/search/jobs/{sid}/results` | Basic / Bearer | Retrieve paginated results for a search job (`?count=`, `?offset=`) |
| `GET`, `POST` | `/services/search/jobs/export` | Basic / Bearer | Execute an SPL query and return results immediately without persisting a search job |
| `GET`, `POST` | `/services/saved/searches` | Basic / Bearer | List or create persisted Saved Searches / Detection Rules (`name`, `search`, optional `severity`, `description`, `cron_schedule`, `disabled`) |
| `GET`, `DELETE` | `/services/saved/searches/{name}` | Basic / Bearer | Retrieve or delete a Saved Search by name or ID |
| `GET` | `/api/v1/events` | Basic / Bearer | Query ingested events filtered by `index`, `source`, `sourcetype`, `host`, `category`, `severity`, `q`, `limit`, `offset` |
| `GET` | `/api/v1/indexes` | Basic / Bearer | List indexes (`main`, `simverse`, plus any seeded or observed indexes) with event counts and earliest/latest timestamps |
| `GET`, `POST` | `/api/v1/alerts` | Basic / Bearer | List alerts (filterable by `status`, `severity`, `rule_name`, `source`, `limit`) or create a manual alert (`201 Created`) |
| `GET` | `/api/v1/alerts/{id}` | Basic / Bearer | Inspect a single alert by ID |
| `POST` | `/api/v1/alerts/{id}/acknowledge` | Basic / Bearer | Transition an `open` alert to `acknowledged` with optional `actor` and `note` (`409 Conflict` if already `closed`) |
| `POST` | `/api/v1/alerts/{id}/close` | Basic / Bearer | Transition an alert to `closed` with optional `actor`, `resolution`, and `note` |

!!! tip "Splunk Namespaced Paths"
    Standard Splunk SDK paths prefixed with `/servicesNS/{owner}/{app}/...` (for example `/servicesNS/admin/search/search/jobs`) are automatically normalized to `/services/...`.

## SPL Query Support

Search endpoints (`/services/search/jobs`, `/services/search/jobs/export`) and detection rules parse Splunk Search Processing Language (SPL) expressions with:

- **Field filters:** `index=`, `source=`, `sourcetype=`, `host=`, `severity=`, `category=`, `protocol=`, and any custom key present inside `fields` or structured `event` payloads.
- **Negation & wildcards:** `!=`, `NOT`, `AND`, `OR`, quoted phrases (`"failed password"`), and `*` wildcards (for example `host=fw*`, `sourcetype=simverse:*`).
- **Free-text substring matching:** bare terms or quoted strings match case-insensitively across `_raw`, metadata fields, and structured JSON payloads.
- **Pipe commands:** `| head N`, `| tail N`, `| reverse`, `| stats count`, and `| stats count by <field>`.

## Examples

```bash
# 1. Check Splunk HEC health
curl --cacert simverse-ca.pem \
  https://hec.splunk.simverse/services/collector/health

# 2. Push a newline-delimited batch of events via HEC
curl --cacert simverse-ca.pem -X POST \
  https://hec.splunk.simverse/services/collector/event \
  -H "Authorization: Splunk simverse-hec-token" \
  -H "Content-Type: application/json" \
  --data-binary $'{"index":"security","host":"fw-01","source":"paloalto","sourcetype":"pan:traffic","fields":{"severity":"critical"},"event":"DENY TCP 198.51.100.42 -> 10.10.1.5:445"}\n{"index":"security","host":"fw-01","source":"paloalto","sourcetype":"pan:traffic","fields":{"severity":"info"},"event":"ALLOW TCP 10.10.1.20 -> 10.10.1.5:443"}'

# 3. Push raw syslog lines via HEC raw collector
curl --cacert simverse-ca.pem -X POST \
  "https://hec.splunk.simverse/services/collector/raw?index=linux&source=/var/log/auth.log&sourcetype=syslog&host=bastion-01&severity=error" \
  -H "Authorization: Splunk simverse-hec-token" \
  --data-binary $'Failed password for root from 203.0.113.9\nAccepted publickey for ops from 10.0.0.2'

# 4. Create a detection rule (saved search)
curl --cacert simverse-ca.pem -X POST \
  https://splunk.simverse/services/saved/searches \
  -u "admin:simverse" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "SMB Lateral Movement Blocked",
    "search": "index=security severity=critical 445",
    "severity": "critical",
    "description": "Alerts on blocked SMB port 445 probes"
  }'

# 5. Dispatch a persisted SPL search job and fetch results
SID=$(curl -s --cacert simverse-ca.pem -X POST \
  https://splunk.simverse/services/search/jobs \
  -H "Authorization: Bearer simverse-siem-token" \
  -d 'search=index=security source=paloalto DENY' | jq -r '.sid')

curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-siem-token" \
  "https://splunk.simverse/services/search/jobs/${SID}/results"

# 6. Run an immediate export search with aggregation
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer simverse-siem-token" \
  --data-urlencode 'search=index=simverse | stats count by source' \
  https://splunk.simverse/services/search/jobs/export

# 7. Query events and indexes via the SIEM REST API
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-siem-token" \
  "https://siem.simverse/api/v1/events?index=simverse&severity=critical&limit=25"

curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-siem-token" \
  https://siem.simverse/api/v1/indexes

# 8. Acknowledge and close an alert
curl --cacert simverse-ca.pem -X POST \
  https://siem.simverse/api/v1/alerts/alert_0123456789abcdef/acknowledge \
  -H "Authorization: Bearer simverse-siem-token" \
  -H "Content-Type: application/json" \
  -d '{"actor":"soc-analyst","note":"Investigating source host"}'

curl --cacert simverse-ca.pem -X POST \
  https://siem.simverse/api/v1/alerts/alert_0123456789abcdef/close \
  -H "Authorization: Bearer simverse-siem-token" \
  -H "Content-Type: application/json" \
  -d '{"actor":"soc-lead","resolution":"Blocked scanner IP at perimeter firewall"}'
```

## Minimal Twin & Scenario Configuration

To start with the default credentials, built-in `main` and `simverse` indexes, and automatic `TelemetryBus` ingestion:

```yaml
saas:
  siem: {}
```

Supported seed keys under `saas.siem`: `auth` / `hec_tokens[]` / `hec_token` / `tokens[]` / `users[]` / `basic_auth[]` / `credentials[]`, `indexes[]`, `saved_searches[]` (aliases: `rules[]`, `detection_rules[]`), `events[]`, `alerts[]`, and `search_jobs[]`.

```yaml
saas:
  siem:
    auth:
      hec_tokens:
        - prod-forwarder-hec-token
      tokens:
        - soar-playbook-bearer-token
      users:
        - username: soc-analyst
          password: analyst-password
    indexes:
      - security
      - compliance
    saved_searches:
      - name: Critical Firewall Deny
        search: index=simverse source=fw01 severity=critical
        severity: critical
        description: Trigger alert on critical firewall telemetry
      - name: Root SSH Failures
        search: index=security sourcetype=syslog "Failed password for root"
        severity: high
    events:
      - id: evt-baseline-001
        index: security
        host: fw01.net.simverse
        source: fw01
        sourcetype: pan:traffic
        category: firewall
        severity: warn
        message: "DENY TCP 198.51.100.42 -> 10.10.1.5:3389"
    alerts:
      - id: alert-initial-001
        title: "Perimeter RDP Scan Detected"
        rule_name: "Critical Firewall Deny"
        severity: high
        status: open
        source: fw01
        index: security
        host: fw01.net.simverse
        message: "Multiple blocked RDP connection attempts from 198.51.100.42"
```

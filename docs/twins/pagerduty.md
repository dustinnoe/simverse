# PagerDuty SaaS Twin

<span class="sv-pill">Hostnames: `pagerduty.simverse`, `api.pagerduty.simverse`, `events.pagerduty.simverse`</span>

The PagerDuty SaaS twin emulates the PagerDuty REST API v2, Events API v2 (`POST /v2/enqueue`), OAuth 2.0 token issuance (`POST /oauth/token`), incident lifecycle and audit log entries, services with per-service inbound integration keys, users, multi-tier escalation policies, live on-call lookups, and HMAC-SHA256 signed Webhooks v3 subscriptions.

## Authentication

PagerDuty uses separate authentication models for its REST API v2 and Events API v2, and the twin enforces both faithfully:

### REST API v2 (`api.pagerduty.simverse`, `pagerduty.simverse`)

All REST API v2 and Webhooks v3 routes enforce one of PagerDuty's two documented `Authorization` header schemes:

1. **REST API Key** *(user or general-access API key)*:
   ```text
   Authorization: Token token=<api_key>
   ```
2. **OAuth 2.0 Bearer Token**:
   ```text
   Authorization: Bearer <oauth_token>
   ```

Requests with missing credentials, wrong schemes (such as `Authorization: Basic ...`, `Authorization: Token <key>` without `token=`, sending an API key with `Bearer`, or sending an OAuth token with `Token token=`), unknown tokens, or revoked/expired tokens return HTTP `401 Unauthorized` with PagerDuty's exact error envelope:

```json
{"error":{"message":"You are not authorized to perform this action","code":2006}}
```

Mutations (creating or updating incidents and posting incident notes) also support PagerDuty's `From: <user_email>` header to attribute audit log entries, acknowledgements, and notes to the acting PagerDuty user.

Dynamic OAuth 2.0 access and refresh tokens can be minted via `POST /oauth/token` using `client_credentials`, `authorization_code`, or `refresh_token` grants (form-encoded or JSON, with client credentials in the body or HTTP Basic Auth).

### Events API v2 (`events.pagerduty.simverse`, `pagerduty.simverse`)

`POST /v2/enqueue` does **not** require an `Authorization` header. Instead, callers authenticate by supplying a valid `routing_key` in the JSON request body that matches either the built-in default routing key (`simverse_pd_routing_key`) or any active service's `integration_key`/`routing_key`. Missing `routing_key` values return `400 Bad Request`; unknown or disabled routing keys return `403 Forbidden`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| REST API Key | `u+simverse_pd_api_key` | `Authorization: Token token=u+simverse_pd_api_key` |
| OAuth 2.0 Bearer Token | `simverse_pd_oauth_token` | `Authorization: Bearer simverse_pd_oauth_token` |
| OAuth 2.0 Client | `simverse-pd-client` / `simverse-pd-secret` | `POST /oauth/token` (`client_id` / `client_secret`) |
| Default Events v2 Routing Key | `simverse_pd_routing_key` | `"routing_key": "simverse_pd_routing_key"` in `POST /v2/enqueue` |

Additional credentials can be seeded under `saas.pagerduty.api_keys` (accepted via `Authorization: Token token=...`), `saas.pagerduty.tokens` (accepted via `Authorization: Bearer ...`), `saas.pagerduty.oauth_clients`, `saas.pagerduty.credentials`, or `saas.pagerduty.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health check (`{"status":"ok","service":"pagerduty"}`) |
| `POST` | `/oauth/token` | RFC 6749 OAuth 2.0 token endpoint (`client_credentials`, `authorization_code`, `refresh_token`) |
| `POST` | `/v2/enqueue` | Events API v2 ingestion (`trigger` with `dedup_key` deduplication, `acknowledge`, `resolve`); returns `202 Accepted` |
| `GET`, `POST`, `PUT` | `/incidents` | List (supports `statuses[]`, `service_ids[]`, `urgencies[]`, `user_ids[]`, `incident_key`, `since`, `until`, `sort_by`), create, or bulk-update incidents |
| `GET`, `PUT` | `/incidents/{id}` | Inspect or update an incident (`status`, `escalation_level`, `assignments`, `priority`, `title`, `urgency`, `resolution`) |
| `GET`, `POST` | `/incidents/{id}/notes` | List or append notes on an incident (attributed via `From` header) |
| `GET` | `/incidents/{id}/log_entries` | Retrieve chronological audit log entries (`trigger_log_entry`, `acknowledge_log_entry`, `escalate_log_entry`, `assign_log_entry`, `priority_updated_log_entry`, `annotate_log_entry`, `resolve_log_entry`) |
| `GET`, `POST` | `/services` | List (supports `?query=`) or create services (automatically provisions an Events API v2 `integration_key`/`routing_key`) |
| `GET`, `PUT`, `DELETE` | `/services/{id}` | Inspect, update, or delete (`204 No Content`) a service |
| `POST` | `/services/{id}/integrations` | Attach an additional Events API v2 inbound integration key to a service |
| `GET` | `/users/me` | Return the currently authenticated PagerDuty user |
| `GET`, `POST` | `/users` | List (supports `?query=`) or create users |
| `GET`, `PUT`, `DELETE` | `/users/{id}` | Inspect, update, or delete a user |
| `GET`, `POST` | `/escalation_policies` | List (supports `?query=`, `user_ids[]`) or create multi-tier escalation policies |
| `GET`, `PUT`, `DELETE` | `/escalation_policies/{id}` | Inspect, update, or delete an escalation policy |
| `GET` | `/oncalls` | List current on-call entries derived from escalation policies (supports `escalation_policy_ids[]`, `user_ids[]`, `earliest=true`) |
| `GET` | `/priorities` | List available incident priorities (`P1` through `P5`) |
| `GET`, `POST` | `/webhook_subscriptions` | List (supports `?filter_type=`, `?filter_id=`) or create Webhooks v3 subscriptions |
| `GET`, `PUT`, `DELETE` | `/webhook_subscriptions/{id}` | Inspect, update, or delete a Webhooks v3 subscription |

### Outbound Webhooks (v3)

When incident lifecycle events occur (`incident.triggered`, `incident.acknowledged`, `incident.resolved`, `incident.escalated`, `incident.reassigned`, `incident.priority_updated`, `incident.annotated`), active matching subscriptions receive an HTTP `POST` request with a PagerDuty Webhooks v3 JSON envelope (`{"event": {"id": "...", "event_type": "...", "resource_type": "incident", "occurred_at": "...", "data": {...}}}`) and signed headers:

- `X-PagerDuty-Signature`: `v1=<hmac_sha256_hex>` computed over the raw JSON request body using the subscription's `delivery_method.secret`
- `X-PagerDuty-Event-Type`: Event type identifier (for example, `incident.triggered`)
- `X-Webhook-Id`: Unique delivery event identifier
- Any `custom_headers` configured on `delivery_method.custom_headers`

Subscriptions with `filter.type: "service_reference"` only fire for incidents belonging to `filter.id`; subscriptions with `filter.type: "account_reference"` fire across all services.

## Examples

```bash
# Trigger and deduplicate an alert via Events API v2 (no Authorization header needed)
curl --cacert simverse-ca.pem -X POST https://events.pagerduty.simverse/v2/enqueue \
  -H "Content-Type: application/json" \
  -d '{
    "routing_key": "simverse_pd_routing_key",
    "event_action": "trigger",
    "dedup_key": "db-primary/disk-98pct",
    "payload": {
      "summary": "Primary Postgres data volume above 98%",
      "source": "db-01.prod.simverse",
      "severity": "critical"
    }
  }'

# List triggered high-urgency incidents via REST API v2
curl --cacert simverse-ca.pem \
  -H "Authorization: Token token=u+simverse_pd_api_key" \
  "https://api.pagerduty.simverse/incidents?statuses[]=triggered&urgencies[]=high"

# Acknowledge, escalate, and set P1 priority on an incident with From attribution
curl --cacert simverse-ca.pem -X PUT https://api.pagerduty.simverse/incidents/PINC1234ABCD \
  -H "Authorization: Token token=u+simverse_pd_api_key" \
  -H "From: oncall@acme.simverse" \
  -H "Content-Type: application/json" \
  -d '{
    "incident": {
      "type": "incident_reference",
      "status": "acknowledged",
      "escalation_level": 2,
      "priority": {"id": "PPRI001", "type": "priority_reference"}
    }
  }'

# Exchange OAuth 2.0 client credentials for a Bearer access token
curl --cacert simverse-ca.pem -X POST https://pagerduty.simverse/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=simverse-pd-client&client_secret=simverse-pd-secret&scope=read+write"

# Register a signed Webhooks v3 subscription using OAuth Bearer auth
curl --cacert simverse-ca.pem -X POST https://api.pagerduty.simverse/webhook_subscriptions \
  -H "Authorization: Bearer simverse_pd_oauth_token" \
  -H "Content-Type: application/json" \
  -d '{
    "webhook_subscription": {
      "description": "SOAR incident automation",
      "events": ["incident.triggered", "incident.acknowledged", "incident.resolved"],
      "filter": {"type": "account_reference"},
      "delivery_method": {
        "type": "http_delivery_method",
        "url": "https://soar.simverse/hooks/pagerduty",
        "secret": "acme_pd_webhook_secret"
      },
      "active": true
    }
  }'
```

## Minimal Twin & Scenario Configuration

To start with the built-in default user (`PUSER01`), escalation policy (`PESCP01`), service (`PSVC001` using routing key `simverse_pd_routing_key`), and default credentials:

```yaml
saas:
  pagerduty: {}
```

Supported seed keys under `saas.pagerduty`: `auth` / `api_keys` / `tokens` / `oauth_clients` / `credentials`, `users[]`, `escalation_policies[]`, `services[]` (with `integration_key` / `routing_key`), `priorities[]`, `incidents[]` (with optional `dedup_key` and `notes[]`), `oncalls[]`, and `webhook_subscriptions[]` (or `webhooks[]`).

```yaml
saas:
  pagerduty:
    api_keys:
      - email: soc-lead@acme.simverse
        token: u+soc_automation_key
    users:
      - id: PUSR_ALICE
        name: Alice Mercer
        email: soc-lead@acme.simverse
        role: admin
      - id: PUSR_BOB
        name: Bob Chen
        email: bob@acme.simverse
        role: user
    escalation_policies:
      - id: PESP_SEC
        name: Security Incident Response
        escalation_rules:
          - escalation_delay_in_minutes: 15
            targets:
              - id: PUSR_ALICE
                type: user_reference
          - escalation_delay_in_minutes: 30
            targets:
              - id: PUSR_BOB
                type: user_reference
    services:
      - id: PSVC_SIEM
        name: SIEM Detections
        escalation_policy_id: PESP_SEC
        routing_key: siem_prod_routing_key
    incidents:
      - id: PINC_001
        title: "Impossible travel login detected on admin account"
        service_id: PSVC_SIEM
        status: triggered
        urgency: high
        dedup_key: siem/impossible-travel-99
        notes:
          - user_id: PUSR_ALICE
            content: "Checking IdP sign-in logs and source ASN."
    webhook_subscriptions:
      - description: SOAR Incident Sync
        events:
          - incident.triggered
          - incident.acknowledged
          - incident.resolved
        url: https://soar.simverse/hooks/pagerduty
        secret: acme_pd_webhook_secret
```

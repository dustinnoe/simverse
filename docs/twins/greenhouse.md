# Greenhouse SaaS Twin

<span class="sv-pill">Hostnames: `greenhouse.simverse`, `harvest.greenhouse.simverse`</span>

The Greenhouse SaaS twin emulates the Greenhouse Harvest API v1 (`/v1/...`), covering job requisitions and interview pipeline stages, candidate profiles and activity feed notes, application lifecycle transitions (`advance`, `move`, `reject`, `hire`), offers, scheduled interviews, scorecards, `On-Behalf-Of` audit attribution, and HMAC-SHA256 signed outbound webhooks.

## Authentication

All endpoints under `/v1/...` enforce Greenhouse Harvest API v1's documented **HTTP Basic Auth ONLY** scheme:

```text
Authorization: Basic base64("<api_key>:")
```

Pass the Harvest API key as the HTTP Basic username and leave the password **empty** (note the trailing colon in `curl -u "<api_key>:"`).

Requests with missing credentials, an unsupported scheme (including `Authorization: Bearer <key>`), a non-empty Basic Auth password, or an unknown, expired, or revoked API key receive HTTP `401 Unauthorized` with `WWW-Authenticate: Basic realm="Greenhouse Harvest API"` and Greenhouse's exact error payload:

```json
{"message":"Invalid Basic Auth credentials"}
```

### Built-in Default Credentials

| Credential Type | Value / Format | Usage |
| :--- | :--- | :--- |
| Harvest API Key (Basic Auth) | `simverse_greenhouse_harvest_key` (empty password) | `curl -u "simverse_greenhouse_harvest_key:"` |

Additional Harvest API keys can be seeded under `saas.greenhouse.api_keys`, `saas.greenhouse.tokens`, `saas.greenhouse.credentials`, or `saas.greenhouse.auth`.

### `On-Behalf-Of` Header

Write endpoints (`POST`, `PATCH`, `DELETE`) accept Greenhouse's `On-Behalf-Of: <user_id>` HTTP header (a positive integer Greenhouse user ID). When supplied, the twin records the acting user ID on created/updated resources (`created_by_user_id`, `updated_by_user_id`, note `user_id`) and persists an audit log entry. Non-numeric values return `422 Unprocessable Entity`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health probe (`{"service":"simverse-greenhouse","status":"ok","api_version":"v1"}`) |
| `GET`, `POST` | `/v1/jobs` | List jobs (filterable by `?status=`, `?department_id=`, `?office_id=`, `?requisition_id=`) or create a job requisition (auto-populates 5 default pipeline stages unless `stages` is supplied) |
| `GET`, `PATCH` | `/v1/jobs/{id}` | Retrieve or update job metadata, status (`open`\|`closed`\|`draft`), departments, offices, or custom fields |
| `GET` | `/v1/jobs/{id}/stages` | List interview pipeline stages for a job ordered by `priority` |
| `GET`, `POST` | `/v1/candidates` | List candidates (supports `?email=`, `?job_id=`, `?candidate_ids=`) or create a candidate (supports inline `applications[]`) |
| `GET`, `PATCH`, `DELETE` | `/v1/candidates/{id}` | Inspect (with hydrated `application_ids` and `applications`), update, or delete a candidate and cascade dependent records |
| `GET`, `POST` | `/v1/candidates/{id}/activity_feed/notes` | List or append notes on a candidate's activity feed (`visibility`: `public`\|`private`\|`admin_only`) |
| `GET` | `/v1/candidates/{id}/activity_feed` | Retrieve a candidate's activity feed notes |
| `POST` | `/v1/candidates/{id}/applications` | Attach a new `active` application for a candidate to an existing `job_id` |
| `GET` | `/v1/applications` | List applications (filterable by `?job_id=`, `?candidate_id=`, `?status=`) |
| `GET` | `/v1/applications/{id}` | Retrieve a single application |
| `POST` | `/v1/applications/{id}/advance` | Advance an active application to the next job stage by priority (validates optional `from_stage_id`; fires `candidate_stage_change` webhook) |
| `POST` | `/v1/applications/{id}/move` | Move an active application from `from_stage_id` to `to_stage_id` within the same job (fires `candidate_stage_change` webhook) |
| `POST` | `/v1/applications/{id}/reject` | Transition an active application to `status: "rejected"`, set `rejected_at`, and fire `reject_candidate` webhook |
| `POST` | `/v1/applications/{id}/hire` | Transition an active application to `status: "hired"`, clear `current_stage`, and fire `hire_candidate` webhook |
| `GET` | `/v1/offers` | List offers (filterable by `?application_id=`, `?status=`) |
| `GET`, `PATCH` | `/v1/offers/{id}` | Inspect or update offer `status` (`unresolved`\|`accepted`\|`rejected`\|`deprecated`), `starts_at`, `sent_at`, or `resolved_at` |
| `GET`, `POST` | `/v1/scheduled_interviews` | List (filterable by `?application_id=`, `?starts_after=`, `?ends_before=`) or schedule an interview |
| `GET`, `PATCH`, `DELETE` | `/v1/scheduled_interviews/{id}` | Inspect, update, or delete a scheduled interview |
| `GET` | `/v1/scorecards` | List scorecards (filterable by `?application_id=`, `?interview=`) |
| `GET` | `/v1/scorecards/{id}` | Retrieve a single scorecard |
| `GET` | `/v1/applications/{id}/scorecards` | List all scorecards associated with an application |
| `GET`, `POST`, `DELETE` | `/v1/webhooks`, `/v1/webhooks/{id}` | Inspect, create, or remove outbound webhook subscriptions |
| `GET` | `/v1/webhooks/{id}/deliveries` | Inspect recorded outbound webhook delivery attempts |

!!! info "Outbound Webhook Signatures"
    When events such as `hire_candidate`, `reject_candidate`, `candidate_stage_change`, `new_candidate_application`, `offer_updated`, `job_created`, or `job_updated` occur, matching active webhooks receive an asynchronous HTTP `POST` with `{"action":"<event>","payload":{...}}`. Each request includes Greenhouse's documented `Signature` header:

    ```text
    Signature: sha256 <hmac_sha256_hex>
    ```

    computed using the webhook's `secret` over the raw JSON request body, along with a unique `Greenhouse-Event-ID` header.

## Examples

```bash
# List open jobs using Greenhouse Harvest HTTP Basic Auth (<api_key>: with empty password)
curl --cacert simverse-ca.pem \
  -u "simverse_greenhouse_harvest_key:" \
  "https://harvest.greenhouse.simverse/v1/jobs?status=open"

# Create a new job requisition with On-Behalf-Of attribution
curl --cacert simverse-ca.pem -X POST \
  -u "simverse_greenhouse_harvest_key:" \
  -H "Content-Type: application/json" \
  -H "On-Behalf-Of: 4218086002" \
  https://harvest.greenhouse.simverse/v1/jobs \
  -d '{
    "name": "Senior Detection Engineer",
    "requisition_id": "SEC-2026-14",
    "status": "open"
  }'

# Search candidates by email
curl --cacert simverse-ca.pem \
  -u "simverse_greenhouse_harvest_key:" \
  "https://harvest.greenhouse.simverse/v1/candidates?email=elena@example.com"

# Add a private note to a candidate's activity feed
curl --cacert simverse-ca.pem -X POST \
  -u "simverse_greenhouse_harvest_key:" \
  -H "Content-Type: application/json" \
  -H "On-Behalf-Of: 4218086002" \
  https://harvest.greenhouse.simverse/v1/candidates/4001/activity_feed/notes \
  -d '{
    "body": "Strong Go and cloud security background.",
    "visibility": "private"
  }'

# Advance an application to the next pipeline stage
curl --cacert simverse-ca.pem -X POST \
  -u "simverse_greenhouse_harvest_key:" \
  -H "Content-Type: application/json" \
  -H "On-Behalf-Of: 4218086002" \
  https://harvest.greenhouse.simverse/v1/applications/6001/advance \
  -d '{"from_stage_id": 2001}'

# Hire a candidate (sets status=hired and dispatches signed hire_candidate webhook)
curl --cacert simverse-ca.pem -X POST \
  -u "simverse_greenhouse_harvest_key:" \
  -H "Content-Type: application/json" \
  -H "On-Behalf-Of: 4218086002" \
  https://harvest.greenhouse.simverse/v1/applications/6001/hire \
  -d '{"start_date": "2027-01-15"}'
```

## Minimal Twin & Scenario Configuration

To initialize an empty Greenhouse twin with only the built-in Harvest API key (`simverse_greenhouse_harvest_key`):

```yaml
saas:
  greenhouse: {}
```

Supported seed keys under `saas.greenhouse`: `auth` / `api_keys[]` / `tokens[]` / `credentials[]`, `jobs[]` (with optional inline `stages[]`), `stages[]`, `candidates[]`, `notes[]`, `applications[]`, `offers[]`, `scheduled_interviews[]`, `scorecards[]`, and `webhooks[]`.

```yaml
saas:
  greenhouse:
    api_keys:
      - gh_acme_recruiting_harvest_key
    jobs:
      - id: 1001
        name: Senior Security Engineer
        requisition_id: SEC-2026-01
        status: open
        departments:
          - id: 10
            name: Security
    candidates:
      - id: 4001
        first_name: Elena
        last_name: Rostova
        email_addresses:
          - value: elena@example.com
            type: personal
        tags: [security, golang]
    applications:
      - id: 6001
        candidate_id: 4001
        job_id: 1001
        status: active
    offers:
      - id: 7001
        application_id: 6001
        job_id: 1001
        candidate_id: 4001
        status: unresolved
        starts_at: "2027-01-15"
    scorecards:
      - id: 9001
        application_id: 6001
        candidate_id: 4001
        interview: Technical Interview
        overall_recommendation: strong_yes
    webhooks:
      - id: wh-hris-hire
        name: HRIS Onboarding Sync
        url: https://soar.simverse/hooks/greenhouse
        secret: acme_greenhouse_webhook_secret
        events: [hire_candidate]
        active: true
```

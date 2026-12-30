# Calendly SaaS Twin

<span class="sv-pill">Hostnames: `calendly.simverse`, `api.calendly.simverse`, `auth.calendly.simverse`</span>

The Calendly SaaS twin emulates the Calendly REST API v2 (`https://api.calendly.simverse`) and OAuth 2.0 authorization server (`https://auth.calendly.simverse`)—covering Personal Access Token (PAT) and OAuth 2.0 authentication, user and event type discovery, dynamic availability slot calculation, scheduled event booking and cancellation, invitee inspection, and real outbound HMAC-SHA256 signed webhook deliveries.

## Authentication

All Calendly REST API v2 endpoints require an `Authorization: Bearer <token>` header carrying either a Calendly Personal Access Token (PAT) or an OAuth 2.0 access token minted from `POST /oauth/token`.

Requests with missing headers, unsupported schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Calendly's exact error envelope:

```json
{"title":"Unauthenticated","message":"The access token is invalid"}
```

The OAuth 2.0 endpoints on `auth.calendly.simverse` (and `calendly.simverse`) implement:

- `POST /oauth/token` — Supports `authorization_code`, `refresh_token`, and `client_credentials` grants using form-encoded or JSON parameters (`client_id`, `client_secret`) or HTTP Basic authentication. Returns `access_token`, `refresh_token`, `token_type`, `scope`, `expires_in` (`7200`), `created_at`, `owner`, and `organization`.
- `POST /oauth/revoke` — Revokes an access or refresh token (`token`, with optional `client_id` / `client_secret` validation) so subsequent API calls fail immediately with `401 Unauthenticated`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Personal Access Token (PAT) | `eyJraWQi.simverse_calendly_pat` | `Authorization: Bearer eyJraWQi.simverse_calendly_pat` |
| OAuth 2.0 Client ID | `simverse-calendly-client` | `POST /oauth/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-calendly-secret` | `POST /oauth/token` (`client_secret` or HTTP Basic password) |

Additional PATs, OAuth clients, and credentials can be seeded under `saas.calendly.tokens`, `saas.calendly.oauth_clients`, or `saas.calendly.auth`.

## Supported Endpoints

Single-resource endpoints wrap payloads in `{"resource": ...}`. Collection endpoints wrap payloads in `{"collection": [...], "pagination": {...}}` and support `?count=` (default `20`, max `100`) and `?page_token=` pagination.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-calendly","status":"ok","api_version":"v2"}`) |
| `POST` | `/oauth/token` | Mint OAuth 2.0 access and refresh tokens (`authorization_code`, `refresh_token`, `client_credentials`) |
| `POST` | `/oauth/revoke` | Revoke an OAuth access token, refresh token, or PAT |
| `GET` | `/users/me` | Return the authenticated Calendly user resource |
| `GET` | `/users/{uuid}` | Retrieve a user by UUID |
| `GET` | `/event_types` | List event types (filterable by `user`, `organization`, `active`, and `sort`) |
| `GET` | `/event_types/{uuid}` | Retrieve an event type by UUID |
| `GET` | `/event_type_available_times` | Compute open booking slots for `?event_type=&start_time=&end_time=` (max 7-day range), excluding active booked intervals |
| `GET` | `/scheduled_events` | List scheduled events (filterable by `user`, `organization`, `status`, `invitee_email`, `min_start_time`, `max_start_time`, `sort`) |
| `POST` | `/scheduled_events` | Simulation booking helper that creates a scheduled event and invitee, firing `invitee.created` webhooks |
| `GET` | `/scheduled_events/{uuid}` | Retrieve a scheduled event by UUID |
| `POST` | `/scheduled_events/{uuid}/cancellation` | Cancel an active scheduled event (`status: "canceled"`), update invitees, and fire `invitee.canceled` webhooks |
| `GET` | `/scheduled_events/{uuid}/invitees` | List invitees for a scheduled event (filterable by `email`, `status`, `sort`) |
| `GET` | `/scheduled_events/{uuid}/invitees/{invitee_uuid}` | Retrieve a single invitee belonging to a scheduled event |
| `GET`, `POST` | `/webhook_subscriptions` | List (filterable by `organization`, `scope`, `user`) or create webhook subscriptions |
| `GET`, `DELETE` | `/webhook_subscriptions/{uuid}` | Retrieve or delete (`204 No Content`) a webhook subscription |

!!! info "Outbound Webhook Signatures"
    When `invitee.created` or `invitee.canceled` events occur, the twin dispatches asynchronous HTTP `POST` requests to matching active webhook subscriptions with a `Calendly-Webhook-Signature` header formatted as `t=<unix_timestamp>,v1=<hmac_sha256_hex>`. The HMAC-SHA256 digest is computed over `<unix_timestamp>.<raw_json_body>` using the subscription's `signing_key`.

## Examples

```bash
# Inspect the authenticated user with the built-in PAT
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer eyJraWQi.simverse_calendly_pat" \
  https://api.calendly.simverse/users/me

# Exchange an OAuth 2.0 authorization code on auth.calendly.simverse
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=authorization_code" \
  -d "client_id=simverse-calendly-client" \
  -d "client_secret=simverse-calendly-secret" \
  -d "code=cal_auth_code_42" \
  https://auth.calendly.simverse/oauth/token

# Query available 30-minute slots for the default event type
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer eyJraWQi.simverse_calendly_pat" \
  --data-urlencode "event_type=https://api.calendly.simverse/event_types/00000000-0000-4000-8000-000000000100" \
  --data-urlencode "start_time=2026-12-30T10:00:00Z" \
  --data-urlencode "end_time=2026-12-30T12:00:00Z" \
  https://api.calendly.simverse/event_type_available_times

# Register an organization webhook subscription
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJraWQi.simverse_calendly_pat" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://collector.simverse/calendly","events":["invitee.created","invitee.canceled"],"scope":"organization","signing_key":"whsec_demo_key"}' \
  https://api.calendly.simverse/webhook_subscriptions

# Simulate a new booking (fires invitee.created) and then cancel it (fires invitee.canceled)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJraWQi.simverse_calendly_pat" \
  -H "Content-Type: application/json" \
  -d '{"name":"Security Architecture Review","start_time":"2026-12-30T10:30:00Z","invitee_name":"Dana Guest","invitee_email":"dana@client.example"}' \
  https://api.calendly.simverse/scheduled_events

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJraWQi.simverse_calendly_pat" \
  -H "Content-Type: application/json" \
  -d '{"reason":"Rescheduled by host"}' \
  https://api.calendly.simverse/scheduled_events/<event_uuid>/cancellation
```

## Minimal Twin & Scenario Configuration

To start with an empty Calendly twin using only the default organization (`00000000-0000-4000-8000-000000000001`), default user (`00000000-0000-4000-8000-000000000010`), default 30-minute event type (`00000000-0000-4000-8000-000000000100`), and built-in credentials:

```yaml
saas:
  calendly: {}
```

Supported seed keys under `saas.calendly`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `event_types[]`, `scheduled_events[]` (with optional nested `invitees[]`), `invitees[]`, and `webhook_subscriptions[]` (or `webhooks[]`).

```yaml
saas:
  calendly:
    tokens:
      - id: pat-secops
        owner: usr-alice
        email: alice@acme.simverse
        token: eyJraWQi.secops_calendly_pat
    users:
      - uuid: usr-alice
        name: Alice Chen
        slug: alice-chen
        email: alice@acme.simverse
        organization: org-acme
    event_types:
      - uuid: et-ir-briefing
        name: Incident Briefing
        slug: ir-briefing
        duration: 45
        active: true
        user: usr-alice
        organization: org-acme
    scheduled_events:
      - uuid: ev-ir-01
        name: SEV-1 Incident Briefing
        status: active
        start_time: "2026-12-30T15:00:00Z"
        event_type: et-ir-briefing
        user: usr-alice
        organization: org-acme
        invitees:
          - uuid: inv-ir-01
            name: Bob OnCall
            email: bob@acme.simverse
    webhook_subscriptions:
      - uuid: wh-ir-events
        url: https://collector.simverse/calendly-events
        events: [invitee.created, invitee.canceled]
        scope: organization
        organization: org-acme
        signing_key: whsec_acme_calendly
```

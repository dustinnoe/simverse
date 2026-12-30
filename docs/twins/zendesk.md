# Zendesk SaaS Twin

<span class="sv-pill">Hostnames: `zendesk.simverse`</span>

The Zendesk SaaS twin emulates the Zendesk Support REST API v2 (`/api/v2/...`), OAuth 2.0 token issuance (`POST /oauth/tokens`), ticket lifecycle and comment auditing, Zendesk search query evaluation, user suspension and organization management, and HMAC-SHA256 signed outbound webhooks.

## Authentication

All routes under `/api/v2/...` enforce Zendesk's three documented authentication schemes:

1. **API Token over HTTP Basic Auth** *(standard API authentication)*:
   ```text
   Authorization: Basic base64("{email}/token:{api_token}")
   ```
2. **Password over HTTP Basic Auth**:
   ```text
   Authorization: Basic base64("{email}:{password}")
   ```
3. **OAuth 2.0 Bearer Token**:
   ```text
   Authorization: Bearer <oauth_access_token>
   ```

Requests with missing credentials, undocumented header schemes (such as `X-API-Key` or `Authorization: Token`), mismatched credentials (such as sending an API token without the `/token` username suffix), or revoked/expired tokens return HTTP `401 Unauthorized` with Zendesk's exact error envelope:

```json
{"error":"Couldn't authenticate you"}
```

Dynamic OAuth 2.0 access and refresh tokens can be minted via `POST /oauth/tokens`, supporting `authorization_code`, `client_credentials`, and `refresh_token` grants (JSON or `application/x-www-form-urlencoded`, with client credentials in the body or HTTP Basic header).

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Basic API Token | `admin@acme.simverse/token` / `simverse_zendesk_api_token` | `curl -u "admin@acme.simverse/token:simverse_zendesk_api_token"` |
| Basic Password | `admin@acme.simverse` / `simverse-password` | `curl -u "admin@acme.simverse:simverse-password"` |
| OAuth 2.0 Bearer Token | `simverse_zendesk_oauth_token` | `Authorization: Bearer simverse_zendesk_oauth_token` |
| OAuth 2.0 Client | `simverse-zendesk-client` / `simverse-zendesk-secret` | `POST /oauth/tokens` (`client_id` / `client_secret`) |

Additional credentials can be seeded under `saas.zendesk.tokens`, `saas.zendesk.api_keys`, `saas.zendesk.oauth_clients`, `saas.zendesk.credentials`, or `saas.zendesk.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health check (`{"status":"ok","service":"zendesk"}`) |
| `POST` | `/oauth/tokens` | RFC 6749 OAuth 2.0 token endpoint (`authorization_code`, `client_credentials`, `refresh_token`) |
| `GET` | `/api/v2/users/me.json` | Return the currently authenticated Zendesk user |
| `GET`, `POST` | `/api/v2/users.json` | List users (supports `?role=`, `?email=`, `?external_id=`) or create a user (`end-user`, `agent`, `admin`) |
| `GET`, `PUT`, `DELETE` | `/api/v2/users/{id}.json` | Retrieve, update (including `suspended: true\|false`), or deactivate/delete a user |
| `GET`, `POST` | `/api/v2/organizations.json` | List (supports `?name=`, `?external_id=`) or create organizations |
| `GET`, `PUT`, `DELETE` | `/api/v2/organizations/{id}.json` | Retrieve, update, or delete (`204 No Content`) an organization |
| `GET`, `POST` | `/api/v2/tickets.json` | List (supports `?status=`, `?priority=`, `?external_id=`) or create tickets (`{"ticket":{...}}`) |
| `GET`, `PUT`, `DELETE` | `/api/v2/tickets/{id}.json` | Fetch, update (`status`, `priority`, `tags`, `additional_tags`, `remove_tags`, `custom_fields`, and inline `comment`), or delete a ticket |
| `GET` | `/api/v2/tickets/{id}/comments.json` | List ticket comments (public replies and internal notes; supports `?sort_order=asc\|desc`) |
| `GET` | `/api/v2/search.json` | Search across tickets, users, and organizations via `?query=...` (`type:`, `status:`, `priority:`, `tags:`, `role:`, `suspended:`, comparisons, negation `-`, and free text) |
| `GET`, `POST` | `/api/v2/webhooks` | List (supports `?filter[status]=`, `?filter[name_contains]=`) or create outbound webhooks |
| `GET`, `PUT`, `PATCH`, `DELETE` | `/api/v2/webhooks/{id}` | Inspect, update, or delete a webhook subscription |
| `GET` | `/api/v2/webhooks/{id}/signing_secret` | Retrieve the HMAC-SHA256 signing secret configured for a webhook |

### Outbound Webhooks

When ticket, user, or organization events occur (such as `zen:event-type:ticket.created`, `zen:event-type:ticket.updated`, `zen:event-type:ticket.comment_added`, `zen:event-type:ticket.status_changed`, `zen:event-type:ticket.deleted`, `zen:event-type:user.created`, or `zen:event-type:user.updated`), active matching webhooks receive an HTTP `POST` JSON payload signed according to Zendesk's webhook verification specification:

- `X-Zendesk-Webhook-Signature-Timestamp`: RFC 3339 UTC timestamp string for the delivery
- `X-Zendesk-Webhook-Signature`: Base64-encoded HMAC-SHA256 digest of `timestamp + body` using the webhook's `signing_secret`
- `X-Zendesk-Webhook-Event-Type`: Event type identifier (for example, `zen:event-type:ticket.updated`)

## Examples

```bash
# Inspect the authenticated admin user with API Token Basic auth
curl --cacert simverse-ca.pem \
  -u "admin@acme.simverse/token:simverse_zendesk_api_token" \
  https://zendesk.simverse/api/v2/users/me.json

# Exchange OAuth 2.0 client credentials for a Bearer access token
curl --cacert simverse-ca.pem -X POST https://zendesk.simverse/oauth/tokens \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "simverse-zendesk-client",
    "client_secret": "simverse-zendesk-secret",
    "scope": "read write"
  }'

# Create a high-priority security ticket with Bearer auth
curl --cacert simverse-ca.pem -X POST https://zendesk.simverse/api/v2/tickets.json \
  -H "Authorization: Bearer simverse_zendesk_oauth_token" \
  -H "Content-Type: application/json" \
  -d '{
    "ticket": {
      "subject": "Suspicious VPN login from unrecognized ASN",
      "priority": "high",
      "status": "open",
      "tags": ["security", "vpn"],
      "comment": {
        "body": "Employee reported an unexpected MFA prompt at 02:14 UTC.",
        "public": true
      }
    }
  }'

# Append an internal note, update tags, and solve ticket #1
curl --cacert simverse-ca.pem -X PUT https://zendesk.simverse/api/v2/tickets/1.json \
  -u "admin@acme.simverse/token:simverse_zendesk_api_token" \
  -H "Content-Type: application/json" \
  -d '{
    "ticket": {
      "status": "solved",
      "additional_tags": ["contained"],
      "comment": {
        "body": "Session revoked and credentials rotated.",
        "public": false
      }
    }
  }'

# Search unresolved high-priority security tickets
curl --cacert simverse-ca.pem -G https://zendesk.simverse/api/v2/search.json \
  -u "admin@acme.simverse/token:simverse_zendesk_api_token" \
  --data-urlencode "query=type:ticket status<solved priority>=high tags:security"

# Suspend a compromised user account
curl --cacert simverse-ca.pem -X PUT https://zendesk.simverse/api/v2/users/1001.json \
  -u "admin@acme.simverse:simverse-password" \
  -H "Content-Type: application/json" \
  -d '{"user":{"suspended":true}}'
```

## Minimal Twin & Scenario Configuration

To start with the built-in admin user (`admin@acme.simverse`) and default credentials:

```yaml
saas:
  zendesk: {}
```

Supported seed keys under `saas.zendesk`: `auth` / `tokens` / `api_keys` / `oauth_clients` / `credentials`, `organizations[]`, `users[]`, `tickets[]` (with optional inline `comment` or `comments[]`), and `webhooks[]`.

```yaml
saas:
  zendesk:
    api_keys:
      - email: soc-bot@acme.simverse
        token: zd_soc_automation_token
    organizations:
      - id: 2001
        name: Acme Corp
        domain_names: [acme.simverse]
        tags: [enterprise]
    users:
      - id: 1001
        name: Alice Mercer
        email: alice@acme.simverse
        role: agent
        organization_id: 2001
      - id: 1002
        name: Bob Contractor
        email: bob@acme.simverse
        role: end-user
        organization_id: 2001
    tickets:
      - id: 101
        subject: "Phishing attachment reported in Finance"
        status: open
        priority: urgent
        requester_id: 1002
        assignee_id: 1001
        organization_id: 2001
        tags: [security, phishing]
        comments:
          - author_id: 1002
            body: "Received suspicious invoice PDF from external sender."
            public: true
    webhooks:
      - name: SOAR Ticket Mirror
        endpoint: https://soar.simverse/hooks/zendesk
        status: active
        subscriptions:
          - zen:event-type:ticket.created
          - zen:event-type:ticket.updated
        signing_secret: acme_zendesk_webhook_secret
```

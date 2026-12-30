# Confluence SaaS Twin

<span class="sv-pill">Hostnames: `confluence.simverse`</span>

The Confluence SaaS twin emulates Atlassian Confluence Cloud REST API v2 alongside the v1 CQL search endpoint—covering spaces, pages with optimistic version concurrency (`409 Conflict`), footer comments, page labels, CQL queries, OAuth 2.0 token exchange, and signed outbound webhooks. Both `/wiki/api/v2/...` and `/api/v2/...` (as well as `/wiki/rest/api/...` and `/rest/api/...`) path prefixes are supported transparently.

## Authentication

All Confluence API endpoints require strict authentication matching Atlassian Cloud and Data Center documentation. Unauthenticated requests, unsupported schemes, unknown tokens, or revoked credentials return HTTP `401 Unauthorized` with the Confluence v2 error envelope:

```json
{
  "errors": [
    {
      "status": 401,
      "code": "UNAUTHORIZED",
      "title": "Authentication required",
      "detail": "Provide Authorization: Basic <base64(email:api_token)> or Authorization: Bearer <token>"
    }
  ]
}
```

### Supported Schemes

| Scheme | Header Format | Use Case |
| :--- | :--- | :--- |
| **HTTP Basic Auth** | `Authorization: Basic base64(email:api_token)` | Atlassian Cloud API token authentication |
| **Bearer Token** | `Authorization: Bearer <token>` | OAuth 2.0 (3LO) access tokens and Data Center Personal Access Tokens (PATs) |

### OAuth 2.0 Token Endpoints

- **Token Exchange:** `POST /oauth/token` (alias `POST /oauth2/token`) — supports `client_credentials`, `authorization_code`, and `refresh_token` grants using client credentials in HTTP Basic Auth or the request body.
- **Token Revocation:** `POST /oauth/revoke` (alias `POST /oauth2/revoke`) — revokes a persisted or built-in credential by `token` or `id`.

### Built-In Default Credentials

| Type | Identifier / Email | Secret / Token |
| :--- | :--- | :--- |
| **Basic (Atlassian API Token)** | `admin@acme.simverse` | `ATATT3xSimverseConfluenceToken` |
| **Bearer (PAT / OAuth)** | `admin@acme.simverse` | `simverse-confluence-token` |
| **OAuth 2.0 Client** | `simverse-confluence-client` | `simverse-confluence-secret` |

!!! note "Strict Scheme Enforcement"
    Basic API tokens cannot be presented under `Authorization: Bearer`, and Bearer/PAT tokens cannot be used with HTTP Basic Auth. OAuth client credentials are only accepted at `/oauth/token` and `/oauth/revoke`, not directly against Confluence REST endpoints.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/status` | Unauthenticated health check (`{"state":"RUNNING"}`) |
| `POST` | `/oauth/token` | Mint OAuth 2.0 Bearer access and refresh tokens (`client_credentials`, `authorization_code`, `refresh_token`) |
| `POST` | `/oauth/revoke` | Revoke an access token, PAT, or API token |
| `GET`, `POST` | `/wiki/api/v2/spaces` | List spaces (filter by `keys`, `ids`, `type`, `status`; cursor pagination with `limit` & `cursor`) or create a space |
| `GET` | `/wiki/api/v2/spaces/{id}` | Fetch a single space by ID |
| `GET` | `/wiki/api/v2/spaces/{id}/pages` | List pages belonging to a space (supports `title`, `status`, `limit`, `cursor`) |
| `GET`, `POST` | `/wiki/api/v2/pages` | List pages (filter by `space-id`, `id`, `title`, `status`) or create a page (`spaceId`, `title`, `status`, `parentId`, `body.storage.value` or `body.value`) |
| `GET`, `PUT`, `DELETE` | `/wiki/api/v2/pages/{id}` | Fetch, update (enforces `version.number == current + 1`, returning `409 Conflict` on mismatch), or delete a page |
| `GET`, `POST` | `/wiki/api/v2/pages/{id}/footer-comments` | List or append footer comments on a specific page |
| `GET`, `POST` | `/wiki/api/v2/footer-comments` | List all footer comments (optional `?page-id=`) or create a footer comment by `pageId` |
| `GET`, `PUT`, `DELETE` | `/wiki/api/v2/footer-comments/{id}` | Fetch, update, or delete an individual footer comment |
| `GET`, `POST`, `DELETE` | `/wiki/api/v2/pages/{id}/labels` | List labels (optional `?prefix=`), add one or more labels, or remove a label via `?name=...` or `DELETE /wiki/api/v2/pages/{id}/labels/{name}` |
| `GET` | `/wiki/rest/api/search` | Search pages and comments using CQL (`?cql=...`, `start`, `limit`) |
| `GET` | `/wiki/rest/api/user/current` | Return the authenticated caller's account details |
| `GET`, `POST` | `/wiki/rest/webhooks/1.0/webhook` | List or register outbound webhooks (alias `/wiki/api/v2/webhooks`); events: `space_created`, `page_created`, `page_updated`, `page_removed`, `comment_created`, `label_added`, `label_removed`, or `*` |
| `GET`, `DELETE` | `/wiki/rest/webhooks/1.0/webhook/{id}` | Inspect or delete a webhook subscription |
| `GET` | `/wiki/api/v2/webhooks/deliveries` | Inspect recorded outbound webhook delivery attempts |

## Supported CQL Grammar

The built-in CQL evaluator on `GET /wiki/rest/api/search?cql=...` supports `AND`, `OR`, `NOT`, parentheses `(...)`, `ORDER BY ...`, and comparison operators `=`, `!=`, `~`, `!~`, `IN (...)`, and `NOT IN (...)` across:
`space`, `space.key`, `type` (`page`, `comment`), `id`, `status`, `title`, `text` (searches title, stripped HTML body, space name/key, and labels), `label`, `creator`, and `parent` / `ancestor`.

## Outbound Webhooks

When a subscribed event fires, the twin dispatches an asynchronous HTTP `POST` request with:

- `X-Confluence-Event`: event name (for example, `page_created`)
- `X-Atlassian-Webhook-Identifier`: unique delivery UUIDv7
- `X-Hub-Signature` and `X-Hub-Signature-256`: `sha256=<hex>` HMAC-SHA256 digest of the raw JSON body when the webhook has a `secret` configured

## Examples

```bash
# Create a space using Atlassian Cloud Basic Auth
curl --cacert simverse-ca.pem -X POST https://confluence.simverse/wiki/api/v2/spaces \
  -u "admin@acme.simverse:ATATT3xSimverseConfluenceToken" \
  -H "Content-Type: application/json" \
  -d '{"key":"ENG","name":"Engineering","type":"global"}'

# Create a page using Bearer token authentication
curl --cacert simverse-ca.pem -X POST https://confluence.simverse/wiki/api/v2/pages \
  -H "Authorization: Bearer simverse-confluence-token" \
  -H "Content-Type: application/json" \
  -d '{
    "spaceId": "100001",
    "title": "Incident Response Runbook",
    "status": "current",
    "body": {
      "storage": {
        "representation": "storage",
        "value": "<p>Step 1: Isolate affected hosts and rotate credentials.</p>"
      }
    }
  }'

# Update a page with optimistic concurrency (version.number must be current + 1)
curl --cacert simverse-ca.pem -X PUT https://confluence.simverse/wiki/api/v2/pages/200001 \
  -H "Authorization: Bearer simverse-confluence-token" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Incident Response Runbook",
    "body": {
      "storage": {
        "representation": "storage",
        "value": "<p>Step 1: Isolate affected hosts, rotate credentials, and snapshot evidence.</p>"
      }
    },
    "version": {
      "number": 2,
      "message": "Add evidence snapshot step"
    }
  }'

# Search pages with CQL
curl --cacert simverse-ca.pem -G https://confluence.simverse/wiki/rest/api/search \
  -u "admin@acme.simverse:ATATT3xSimverseConfluenceToken" \
  --data-urlencode 'cql=space = ENG AND type = page AND text ~ "credentials"'
```

## Minimal Twin & Scenario Configuration

To initialize an empty Confluence twin in a scenario, provide an empty map:

```yaml
saas:
  confluence: {}
```

Supported seed keys under `saas.confluence`:

- `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`: additional credentials persisted alongside the built-in defaults
- `spaces[]`: `id`, `key` *(required)*, `name`, `type` *(default `global`)*, `status` *(default `current`)*, `description`, `author_id`, `homepage_id`
- `pages[]`: `id`, `space_id` or `space_key`, `parent_id`, `title`, `status` *(default `current`)*, `body` *(HTML string or v2 storage object)*, `version`, `labels[]`, `author_id`
- `footer_comments[]` (or `comments[]`): `id`, `page_id` *(required)*, `parent_comment_id`, `body`, `status`, `author_id`
- `webhooks[]`: `id`, `name`, `url` *(required)*, `events[]`, `secret`, `active`

```yaml
saas:
  confluence:
    tokens:
      - token: pat-oncall-responder
        owner: oncall
        email: oncall@acme.simverse
    spaces:
      - id: "1001"
        key: SEC
        name: Security Operations
        description: Incident response playbooks and postmortems
    pages:
      - id: "2001"
        space_key: SEC
        title: Credential Containment Playbook
        body: "<p>Revoke leaked API tokens and audit recent access logs.</p>"
        labels: [security, runbook]
    footer_comments:
      - page_id: "2001"
        body: "<p>Reviewed during Q4 tabletop exercise.</p>"
```

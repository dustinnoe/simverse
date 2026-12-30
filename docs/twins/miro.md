# Miro SaaS Twin

<span class="sv-pill">Hostnames: `miro.simverse`, `api.miro.simverse`</span>

The Miro SaaS twin emulates the Miro REST API v2 (`https://api.miro.simverse/v2/*`) and OAuth 2.0 endpoints (`https://api.miro.simverse/v1/oauth/*`)—covering boards, generic and typed board items (sticky notes, cards, shapes, frames), connectors between items, board member sharing and role management, and optional signed outbound webhook deliveries.

## Authentication

All `/v2/*` endpoints (and `GET /v1/oauth-token`) require an `Authorization: Bearer <access_token>` header carrying a Miro OAuth 2.0 access token.

Requests with missing headers, wrong authorization schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Miro's standard JSON error envelope:

```json
{
  "status": 401,
  "code": "tokenNotProvided",
  "message": "Token not provided",
  "type": "error"
}
```

The OAuth 2.0 token endpoint (`POST /v1/oauth/token`) accepts `authorization_code`, `refresh_token`, and `client_credentials` grants using either form/JSON parameters (`client_id`, `client_secret`) or HTTP Basic Auth. Responses include `access_token`, `refresh_token`, `token_type`, `expires_in`, `scope`, `team_id`, and `user_id`. Tokens can be inspected at `GET /v1/oauth-token` and revoked at `POST /v1/oauth/revoke`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| OAuth 2.0 Access Token | `simverse-miro-access-token` | `Authorization: Bearer simverse-miro-access-token` |
| OAuth 2.0 Client ID | `simverse-miro-client` | `POST /v1/oauth/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-miro-secret` | `POST /v1/oauth/token` (`client_secret` or HTTP Basic password) |

Additional access tokens, OAuth clients, and credentials can be seeded under `saas.miro.tokens`, `saas.miro.oauth_clients`, or `saas.miro.auth`.

## Supported Endpoints

Boards and board members use offset pagination (`limit`, `offset`) returning `type: "list"`. Board items and connectors use cursor pagination (`limit`, `cursor`) returning `type: "cursor-list"`.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/v1/oauth/token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for Bearer access and refresh tokens |
| `POST` | `/v1/oauth/revoke` | Revoke an access or refresh token (`204 No Content`) |
| `GET` | `/v1/oauth-token` | Return authenticated token context (`team`, `user`, `scopes`) |
| `GET`, `POST` | `/v2/boards` | List boards (supports `?query=`, `?team_id=`, `?owner=`, `?sort=`, `?limit=`, `?offset=`) or create a new board (`201 Created`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}` | Fetch, update (`name`, `description`, `policy`), or delete a board and its nested items, connectors, and members |
| `GET` | `/v2/boards/{board_id}/items` | List board items (supports `?type=sticky_note,card,...`, `?parent_item_id=`, `?limit=`, `?cursor=`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/items/{item_id}` | Fetch, reposition/reparent, or delete any board item |
| `GET`, `POST` | `/v2/boards/{board_id}/sticky_notes` | List or create sticky notes (`data.content`, `data.shape`: `square` \| `rectangle`, `style`, `position`, `parent`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/sticky_notes/{item_id}` | Fetch, update, or delete a sticky note |
| `GET`, `POST` | `/v2/boards/{board_id}/cards` | List or create cards (`data.title` required, `data.description`, `data.dueDate`, `data.assigneeId`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/cards/{item_id}` | Fetch, update, or delete a card |
| `GET`, `POST` | `/v2/boards/{board_id}/shapes` | List or create shapes (`data.content`, `data.shape`, `style`, `geometry`, `position`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/shapes/{item_id}` | Fetch, update, or delete a shape |
| `GET`, `POST` | `/v2/boards/{board_id}/frames` | List or create frames (`data.title`, `data.format`, `data.type`, `geometry`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/frames/{item_id}` | Fetch, update, or delete a frame (deleting a frame detaches child items) |
| `GET` | `/v2/boards/{board_id}/frames/{item_id}/items` | List items parented inside a specific frame |
| `GET`, `POST` | `/v2/boards/{board_id}/connectors` | List or create connectors linking two existing board items (`startItem.id`, `endItem.id`, `shape`, `captions`, `style`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/connectors/{connector_id}` | Fetch, update, or delete a connector |
| `GET`, `POST` | `/v2/boards/{board_id}/members` | List board members or invite members (`emails[]`, `role`: `viewer` \| `commenter` \| `editor` \| `coowner` \| `owner`) |
| `GET`, `PATCH`, `DELETE` | `/v2/boards/{board_id}/members/{member_id}` | Fetch, update role, or remove a board member |
| `GET`, `POST` | `/v2-experimental/webhooks/board_subscriptions` | List or register optional outbound board webhook subscriptions |
| `GET`, `PATCH`, `DELETE` | `/v2-experimental/webhooks/board_subscriptions/{id}` | Fetch, update, or delete a webhook subscription |

!!! info "Outbound Webhook Signing"
    When webhook subscriptions are registered via `/v2-experimental/webhooks/board_subscriptions` or seeded under `saas.miro.webhooks`, board, item, connector, and member mutations dispatch asynchronous JSON `POST` payloads signed with `X-Miro-Signature` (standard Base64 HMAC-SHA256 of the raw request body using the subscription secret) and `X-Miro-Event`.

## Examples

```bash
# Exchange an OAuth 2.0 authorization code for an access token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=authorization_code" \
  -d "client_id=simverse-miro-client" \
  -d "client_secret=simverse-miro-secret" \
  -d "code=authz_code_42" \
  https://api.miro.simverse/v1/oauth/token

# Create a board using the built-in default Bearer token
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-miro-access-token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Incident War Room","description":"Containment timeline and owners"}' \
  https://api.miro.simverse/v2/boards

# Add a sticky note and a card to a board
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-miro-access-token" \
  -H "Content-Type: application/json" \
  -d '{"data":{"content":"Isolate compromised host","shape":"square"},"style":{"fillColor":"light_pink"},"position":{"x":0,"y":0}}' \
  https://api.miro.simverse/v2/boards/uXjVSeedBoard1=/sticky_notes

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-miro-access-token" \
  -H "Content-Type: application/json" \
  -d '{"data":{"title":"Rotate CI credentials","description":"Revoke leaked deploy tokens"}}' \
  https://api.miro.simverse/v2/boards/uXjVSeedBoard1=/cards

# List only sticky notes and cards on the board
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-miro-access-token" \
  "https://api.miro.simverse/v2/boards/uXjVSeedBoard1=/items?type=sticky_note,card"

# Share the board with a new editor
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-miro-access-token" \
  -H "Content-Type: application/json" \
  -d '{"emails":["alice@acme.simverse"],"role":"editor"}' \
  https://api.miro.simverse/v2/boards/uXjVSeedBoard1=/members
```

## Minimal Twin & Scenario Configuration

To start with an empty Miro twin using only the built-in OAuth 2.0 access token and client credentials:

```yaml
saas:
  miro: {}
```

Supported seed keys under `saas.miro`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `boards[]` (with optional nested `items[]`, `connectors[]`, and `members[]`), top-level `items[]`, `connectors[]`, `members[]`, and `webhooks[]`.

```yaml
saas:
  miro:
    tokens:
      - id: tok-secops
        owner: Alice Chen
        email: alice@acme.simverse
        token: miro-secops-scenario-token
    boards:
      - id: uXjVIncident01=
        name: Incident War Room
        description: Active containment workspace
        members:
          - id: "3458764500000000009"
            name: Alice Chen
            email: alice@acme.simverse
            role: coowner
        items:
          - id: "3458764500000001001"
            type: frame
            data:
              title: Containment Actions
              format: custom
          - id: "3458764500000001002"
            type: sticky_note
            data:
              content: Revoke exposed OAuth token
              shape: square
            parent:
              id: "3458764500000001001"
          - id: "3458764500000001003"
            type: card
            data:
              title: Audit board sharing policies
            parent:
              id: "3458764500000001001"
        connectors:
          - id: "3458764500000002001"
            startItem:
              id: "3458764500000001002"
            endItem:
              id: "3458764500000001003"
            shape: elbowed
    webhooks:
      - id: wh-miro-audit
        board_id: uXjVIncident01=
        callback_url: https://collector.simverse/miro-events
        secret: miro_audit_hook_secret
```

# Monday.com SaaS Twin

<span class="sv-pill">Hostnames: `monday.simverse`, `api.monday.simverse`</span>

The Monday.com SaaS twin emulates the Monday.com GraphQL API v2 (`POST /v2`) alongside OAuth 2.0 token issuance (`POST /oauth2/token`). It provides persistent workspaces, boards, groups, columns, items with typed column values, cursor-paginated `items_page` and `items_page_by_column_values` queries, item updates, and board webhooks with synchronous challenge handshakes and signed outbound event deliveries.

## Authentication

All `/v2` GraphQL requests require an `Authorization` header carrying either:

- A raw Monday.com API token without a scheme prefix: `Authorization: <api_token>` (the primary format documented by Monday.com)
- A Bearer token (for API tokens or OAuth 2.0 access tokens): `Authorization: Bearer <token>`

Requests that omit the header, supply an unsupported scheme (such as `Basic` or `Token`), or present an unknown, expired, or revoked token receive `401 Unauthorized` with Monday.com's error envelope:

```json
{
  "errors": ["Not Authenticated"]
}
```

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| API Token | `eyJhbGci.simverse_monday_token` | `Authorization: eyJhbGci.simverse_monday_token` or `Authorization: Bearer eyJhbGci.simverse_monday_token` |
| OAuth 2.0 Client ID | `simverse-monday-client` | `POST /oauth2/token` (HTTP Basic or form/JSON `client_id`) |
| OAuth 2.0 Client Secret | `simverse-monday-secret` | `POST /oauth2/token` (HTTP Basic or form/JSON `client_secret`) |

The OAuth 2.0 token endpoint (`POST /oauth2/token`) accepts `client_credentials`, `authorization_code`, and `refresh_token` grants via form-encoded or JSON payloads and returns `access_token`, `token_type`, `expires_in`, `refresh_token`, and `scope`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/v2` | Execute Monday.com GraphQL queries and mutations (`{"query":"...","variables":{...},"operationName":"..."}`) with optional `API-Version` header (e.g., `2024-10`, `2025-01`) |
| `POST` | `/oauth2/token` | Issue or refresh OAuth 2.0 access tokens |
| `GET` | `/health` | Unauthenticated liveness probe (`{"status":"ok","service":"monday"}`) |

### GraphQL Queries (`POST /v2`)

| Query Field | Arguments | Returned Fields |
| :--- | :--- | :--- |
| `me` | — | `id`, `name`, `email`, `title`, `is_admin`, `enabled`, `account { id name slug }`, `created_at` |
| `workspaces` | `ids`, `kind`, `state`, `limit`, `page` | `id`, `name`, `kind`, `description`, `state`, `created_at` |
| `boards` | `ids`, `workspace_ids`, `board_kind`, `state`, `limit`, `page` | `id`, `name`, `description`, `board_kind`, `state`, `workspace_id`, `workspace`, `columns`, `groups`, `items_count`, `items_page { cursor items { ... } }` |
| `items` | `ids`, `limit`, `page`, `newest_first`, `exclude_nonactive` | `id`, `name`, `state`, `board`, `group { id title color position }`, `column_values { id text value type column }`, `updates { id body text_body creator_id created_at }`, `creator_id`, `created_at`, `updated_at` |
| `items_page_by_column_values` | `board_id`, `columns`, `limit`, `cursor` | `cursor`, `items { ... }` filtered by exact column value matches (AND across columns, OR within `column_values`) |
| `next_items_page` | `cursor`, `limit` | `cursor`, `items { ... }` continuing pagination from a prior `cursor` |
| `webhooks` | `board_id` | `id`, `board_id`, `event`, `config` |
| `updates` | `limit`, `page` | `id`, `item_id`, `body`, `text_body`, `creator_id`, `created_at`, `updated_at` |

### GraphQL Mutations (`POST /v2`)

| Mutation Field | Arguments | Behavior |
| :--- | :--- | :--- |
| `create_workspace` | `name`, `kind`, `description` | Create an `open` or `closed` workspace |
| `create_board` | `board_name`, `board_kind`, `workspace_id`, `description` | Create a `public`, `private`, or `share` board with default columns (`name`, `person`, `status`, `date4`) and default `topics` group |
| `create_group` | `board_id`, `group_name`, `group_color` | Add a horizontal item group to a board |
| `create_column` | `board_id`, `title`, `column_type`, `id`, `description`, `defaults` | Add a typed column (`text`, `status`, `numbers`, `date`, `checkbox`, `people`, etc.) to a board |
| `create_item` | `board_id`, `group_id`, `item_name`, `column_values` | Create an item in the target (or first) group and dispatch `create_item` webhooks |
| `change_simple_column_value` | `board_id`, `item_id`, `column_id`, `value` | Update a single column value using a simple string and dispatch `change_column_value` / `change_status_column_value` webhooks |
| `change_column_value` | `board_id`, `item_id`, `column_id`, `value` | Update a single column value using a JSON value payload |
| `change_multiple_column_values` | `board_id`, `item_id`, `column_values` | Atomically validate and update multiple columns on an item |
| `move_item_to_group` | `item_id`, `group_id` | Move an item to another group on the same board |
| `archive_item` | `item_id` | Transition item state to `archived` (omitted from active `items_page`, retained in `items(ids)`) |
| `delete_item` | `item_id` | Permanently delete an item and return its final record with `state: "deleted"` |
| `create_update` | `item_id`, `body` | Append an update comment to an item and dispatch `create_update` webhooks |
| `create_webhook` | `board_id`, `url`, `event`, `config` | Perform a synchronous challenge handshake (`POST {"challenge":"..."}`) and register a board webhook |
| `delete_webhook` | `id` | Remove a registered webhook subscription |

!!! info "Webhook Challenge Handshake & Signatures"
    - When `create_webhook` is called, the twin sends an HTTP `POST` to `url` with `{"challenge": "<random>"}` and requires a `2xx` response echoing the exact `{"challenge": "<random>"}` JSON object before saving the webhook.
    - When matching mutations occur (`create_item`, `change_column_value`, `change_status_column_value`, `change_specific_column_value`, `create_update`, `move_item_to_group`, `item_archived`, `item_deleted`), the twin asynchronously posts Monday.com's `{"event": {...}}` JSON payload signed with an HS256 JWT in the `Authorization` header and `X-Monday-Signature: sha256=<hex>` computed with the webhook signing secret (`simverse-monday-signing-secret` by default).

## Example: GraphQL Queries, Mutations & Webhooks

```bash
# Verify the default API token and inspect the current user
curl --cacert simverse-ca.pem -X POST https://api.monday.simverse/v2 \
  -H "Authorization: eyJhbGci.simverse_monday_token" \
  -H "API-Version: 2025-01" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ me { id name email } }"}'

# Create a board, add a column, and create an item with column values
curl --cacert simverse-ca.pem -X POST https://api.monday.simverse/v2 \
  -H "Authorization: eyJhbGci.simverse_monday_token" \
  -H "Content-Type: application/json" \
  -d '{"query":"mutation { create_board(board_name: \"Security Operations\", board_kind: private) { id name groups { id title } columns { id title type } } }"}'

# Query items matching column values with GraphQL variables
curl --cacert simverse-ca.pem -X POST https://api.monday.simverse/v2 \
  -H "Authorization: Bearer eyJhbGci.simverse_monday_token" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "query ($boardId: ID!) { items_page_by_column_values(board_id: $boardId, columns: [{ column_id: \"status\", column_values: [\"Working on it\"] }]) { cursor items { id name group { id title } column_values { id text value type } } } }",
    "variables": { "boardId": "1000000" }
  }'

# Exchange OAuth 2.0 client credentials for a Bearer token
curl --cacert simverse-ca.pem -X POST https://monday.simverse/oauth2/token \
  -u "simverse-monday-client:simverse-monday-secret" \
  -d "grant_type=client_credentials"
```

## Minimal Twin & Scenario Configuration

To seed an empty Monday.com twin with only the built-in default credentials:

```yaml
saas:
  monday: {}
```

Supported seed keys under `saas.monday`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `workspaces[]` (`id`, `name`, `kind`, `description`, `state`), `boards[]` (`id`, `name`, `description`, `board_kind`, `state`, `workspace_id`, `columns[]`, `groups[]`, nested `items[]`), `items[]` (`id`, `board_id`, `group_id`, `name`, `state`, `column_values`, `creator_id`, nested `updates[]`), `updates[]` (`id`, `item_id`, `body`, `text_body`, `creator_id`), and `webhooks[]` (`id`, `board_id`, `event`, `url`, `config`, `signing_secret`).

```yaml
saas:
  monday:
    tokens:
      - id: tok-secops-bot
        token: eyJhbGci.secops_bot_token
        owner: SecOps Bot
        email: secops@acme.simverse
        tenant_id: "100001"
        metadata:
          user_id: "1042"
    workspaces:
      - id: "5001"
        name: Security Operations
        kind: closed
    boards:
      - id: "6001"
        name: Incident Response
        board_kind: private
        workspace_id: "5001"
        columns:
          - id: name
            title: Name
            type: name
          - id: status
            title: Status
            type: status
          - id: severity
            title: Severity
            type: status
        groups:
          - id: active_incidents
            title: Active Incidents
        items:
          - id: "7001"
            group_id: active_incidents
            name: Rotate exposed CI token
            column_values:
              status: Working on it
              severity: High
            updates:
              - id: "8001"
                body: Contained compromised credential and rotated secrets.
    webhooks:
      - id: "9001"
        board_id: "6001"
        event: change_column_value
        url: https://hooks.acme.simverse/monday
```

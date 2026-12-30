# Notion SaaS Twin

<span class="sv-pill">Hostnames: `notion.simverse`, `api.notion.simverse`</span>

The Notion SaaS twin emulates the Notion REST API v1 (`https://api.notion.simverse/v1/*`)—covering OAuth 2.0 token exchange and revocation, workspace users, pages and page property items, hierarchical blocks, databases with property filtering and sorting, workspace search, page/block comments, and signed outbound webhooks.

## Authentication

All `/v1/*` non-OAuth endpoints require **both** headers defined in the official Notion API:

1. `Authorization: Bearer <token>` — accepts an internal integration secret (`ntn_...` or legacy `secret_...`) or a minted OAuth 2.0 access token. Missing, malformed, unknown, or revoked tokens return HTTP `401` with Notion's error envelope:
   ```json
   {"object":"error","status":401,"code":"unauthorized","message":"API token is invalid."}
   ```
2. `Notion-Version: <version>` — required API version header (for example, `2022-06-28` or `2025-09-03`). Omitting it on any `/v1/*` non-OAuth endpoint returns HTTP `400`:
   ```json
   {"object":"error","status":400,"code":"missing_version","message":"Notion-Version header is required."}
   ```

OAuth 2.0 endpoints (`POST /v1/oauth/token` and `POST /v1/oauth/revoke`) authenticate the integration using HTTP Basic Auth (`Authorization: Basic base64(client_id:client_secret)`) and do not require `Notion-Version`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Internal Integration Token | `ntn_simverse_notion_token` | `Authorization: Bearer ntn_simverse_notion_token` |
| Legacy Integration Token Alias | `secret_simverse_notion_token` | `Authorization: Bearer secret_simverse_notion_token` |
| OAuth 2.0 Client | `simverse-notion-client` / `simverse-notion-secret` | HTTP Basic on `POST /v1/oauth/token` and `POST /v1/oauth/revoke` |

Additional tokens, API keys, and OAuth clients can be seeded under `saas.notion.tokens`, `saas.notion.oauth_clients`, or `saas.notion.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/v1/oauth/token` | Exchange `authorization_code` or `refresh_token` using HTTP Basic `client_id:client_secret`; returns `access_token`, `refresh_token`, `bot_id`, `workspace_id`, and `workspace_name` |
| `POST` | `/v1/oauth/revoke` | Revoke an access or refresh token using HTTP Basic `client_id:client_secret` |
| `GET` | `/v1/users` | List workspace users (supports `page_size` and `start_cursor`) |
| `GET` | `/v1/users/me` | Retrieve the authenticated integration bot user |
| `GET` | `/v1/users/{user_id}` | Retrieve a specific user by ID |
| `POST` | `/v1/pages` | Create a page under a `database_id`, `page_id`, or `workspace` with properties and optional child `blocks` |
| `GET` | `/v1/pages/{page_id}` | Retrieve a page and its properties |
| `PATCH` | `/v1/pages/{page_id}` | Update page properties, icon/cover, or archive/trash state (`archived` / `in_trash`) |
| `GET` | `/v1/pages/{page_id}/properties/{property_id}` | Retrieve a single property item (paginated list for `title`/`rich_text`/`relation`/`people`, scalar object for others) |
| `GET` | `/v1/blocks/{block_id}` | Retrieve a block (or a page as a `child_page` block) |
| `PATCH` | `/v1/blocks/{block_id}` | Update a block's type-specific payload or `archived`/`in_trash` flag |
| `DELETE` | `/v1/blocks/{block_id}` | Archive/trash a block (or page) and return the updated block object |
| `GET` | `/v1/blocks/{block_id}/children` | List active child blocks for a page or block (supports `page_size` and `start_cursor`) |
| `PATCH` | `/v1/blocks/{block_id}/children` | Append child blocks to a page or block (supports nested children and `after` positioning) |
| `POST` | `/v1/databases` | Create a database under a parent page or workspace with a typed property schema |
| `GET` | `/v1/databases/{database_id}` | Retrieve database metadata and property schema |
| `PATCH` | `/v1/databases/{database_id}` | Update database title, description, schema properties (set property to `null` to remove), or archive state |
| `POST` | `/v1/databases/{database_id}/query` | Query non-archived pages with `filter` (`and`/`or`, `title`/`rich_text`, `checkbox`, `select`, `status`, `multi_select`, `number`, `date`), `sorts`, `page_size`, and `start_cursor` |
| `POST` | `/v1/search` | Search active pages and databases by `query` text, `filter.value` (`page` or `database`), `sort`, `page_size`, and `start_cursor` |
| `GET` | `/v1/comments?block_id=...` | List comments attached to a page or block |
| `POST` | `/v1/comments` | Create a comment on a `parent` (`page_id`/`block_id`) or reply to an existing `discussion_id` |
| `GET`, `POST`, `DELETE` | `/v1/webhooks`, `/v1/webhooks/{id}` | Manage outbound webhook subscriptions signed with `X-Notion-Signature: sha256=<hmac>` |
| `GET` | `/v1/webhooks/deliveries` | Inspect recorded outbound webhook delivery attempts |

## Examples

```bash
# Verify integration identity
curl --cacert simverse-ca.pem https://api.notion.simverse/v1/users/me \
  -H "Authorization: Bearer ntn_simverse_notion_token" \
  -H "Notion-Version: 2022-06-28"

# Exchange an OAuth 2.0 authorization code for an access token
curl --cacert simverse-ca.pem -X POST https://api.notion.simverse/v1/oauth/token \
  -u "simverse-notion-client:simverse-notion-secret" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"authorization_code","code":"authz_code_42"}'

# Create a page inside a database and append an initial block
curl --cacert simverse-ca.pem -X POST https://api.notion.simverse/v1/pages \
  -H "Authorization: Bearer ntn_simverse_notion_token" \
  -H "Notion-Version: 2022-06-28" \
  -H "Content-Type: application/json" \
  -d '{
    "parent": {"database_id": "db-incidents"},
    "properties": {
      "Name": {"title": [{"text": {"content": "Rotate staging API key"}}]},
      "Status": {"status": {"name": "In Progress"}},
      "Resolved": {"checkbox": false}
    }
  }'

# Query the database with a filter and sort
curl --cacert simverse-ca.pem -X POST https://api.notion.simverse/v1/databases/db-incidents/query \
  -H "Authorization: Bearer ntn_simverse_notion_token" \
  -H "Notion-Version: 2022-06-28" \
  -H "Content-Type: application/json" \
  -d '{
    "filter": {"property": "Resolved", "checkbox": {"equals": false}},
    "sorts": [{"property": "Name", "direction": "ascending"}],
    "page_size": 25
  }'
```

## Minimal Twin & Scenario Configuration

To start with an empty workspace (using the built-in bot user and default credentials):

```yaml
saas:
  notion: {}
```

Supported seed keys under `saas.notion`: `auth` / `tokens` / `oauth_clients` / `credentials`, `users[]`, `databases[]`, `pages[]`, `blocks[]`, `comments[]`, and `webhooks[]`.

```yaml
saas:
  notion:
    tokens:
      - id: tok-secops
        owner: secops-bot
        token: ntn_secops_scenario_token
    users:
      - id: user-alice
        type: person
        name: Alice Chen
        person:
          email: alice@acme.simverse
    databases:
      - id: db-incidents
        parent:
          type: workspace
          workspace: true
        title:
          - text:
              content: Security Incidents
        properties:
          Name:
            title: {}
          Status:
            status: {}
          Resolved:
            checkbox: {}
    pages:
      - id: page-inc-1
        parent:
          database_id: db-incidents
        properties:
          Name:
            title:
              - text:
                  content: Leaked CI Token Investigation
          Status:
            status:
              name: In Progress
          Resolved:
            checkbox: false
    blocks:
      - id: blk-inc-1
        parent_id: page-inc-1
        type: to_do
        to_do:
          rich_text:
            - text:
                content: Revoke compromised integration token
          checked: false
    webhooks:
      - id: wh-audit
        url: https://collector.simverse/notion-events
        verification_token: whsec_notion_audit
        events: [page.created, page.properties_updated, comment.created]
```

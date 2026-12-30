# Coda SaaS Twin

<span class="sv-pill">Hostnames: `coda.simverse`</span>

The Coda SaaS twin emulates the Coda REST API v1 (`https://coda.simverse/apis/v1/*`)—covering caller identity (`whoami`), documents and cloning, hierarchical pages with canvas content updates, tables and column schemas, row CRUD with `query` filtering, `useColumnNames`, pagination, `keyColumns` upserts, batch deletes, button push event recording, async mutation status checks, and optional signed outbound webhooks.

## Authentication

All `/apis/v1/*` endpoints require a Coda API token sent in the standard Bearer authorization header:

```http
Authorization: Bearer <coda_api_token>
```

Requests that omit the `Authorization` header, use another scheme (such as `Basic` or `Token`), or present an unknown, expired, or revoked token receive HTTP `401 Unauthorized` with Coda's error envelope:

```json
{
  "statusCode": 401,
  "statusMessage": "Unauthorized",
  "message": "Unauthorized"
}
```

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| API Bearer Token | `simverse-coda-api-token` | `Authorization: Bearer simverse-coda-api-token` |

Additional API tokens can be seeded per scenario under `saas.coda.tokens`, `saas.coda.api_keys`, `saas.coda.credentials`, or `saas.coda.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/apis/v1/whoami` | Return the authenticated caller's `name`, `loginId`, `tokenName`, `scoped` flag, and workspace reference |
| `GET` | `/apis/v1/mutationStatus/{requestId}` | Check completion status (`{"completed": true}`) of a recorded async mutation |
| `GET`, `POST` | `/apis/v1/docs` | List docs (supports `query`, `isOwner`, `isPublished`, `sourceDoc`, `workspaceId`, `folderId`, `limit`, `pageToken`) or create/clone a doc (`title`, `sourceDoc`, `initialPage`) |
| `GET`, `DELETE` | `/apis/v1/docs/{docId}` | Fetch a doc with live `docSize` counts or delete a doc (`202 Accepted`, cascades pages, tables, and rows) |
| `GET`, `POST` | `/apis/v1/docs/{docId}/pages` | List pages (paginated) or create a page (`202 Accepted`, supports `parentPageId` and `pageContent`) |
| `GET`, `PUT`, `DELETE` | `/apis/v1/docs/{docId}/pages/{pageIdOrName}` | Fetch (resolves by ID or name, hydrates `parent` and `children`), update metadata or canvas content (`replace` or `append`), or delete a page |
| `GET`, `POST` | `/apis/v1/docs/{docId}/tables` | List tables/views (supports `sortBy=name`, `tableTypes`, `limit`, `pageToken`) or create a table with column definitions |
| `GET` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}` | Fetch table metadata and live `rowCount` (resolves by ID or name) |
| `GET` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}/columns` | List column schemas for a table (paginated); also supports `GET .../columns/{columnIdOrName}` |
| `GET` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}/rows` | List rows (supports `query=<col>:<val>`, `useColumnNames`, `sortBy`, `limit`, `pageToken`) |
| `POST` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}/rows` | Batch insert or upsert via `keyColumns`, returning `202 Accepted` with `requestId` and `addedRowIds` |
| `DELETE` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}/rows` | Batch delete rows specified in `{"rowIds": [...]}` (`202 Accepted`) |
| `GET`, `PUT`, `DELETE` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}/rows/{rowIdOrName}` | Fetch, update cell values, or delete a single row (resolves by row ID or display column value) |
| `POST`, `GET` | `/apis/v1/docs/{docId}/tables/{tableIdOrName}/rows/{rowIdOrName}/buttons/{columnIdOrName}` | Push a button column (`202 Accepted`, persists a button push event and dispatches matching webhooks) or inspect recorded button push events |

!!! info "Name Resolution, Row Queries & Upserts"
    - Path parameters `{pageIdOrName}`, `{tableIdOrName}`, `{rowIdOrName}`, and `{columnIdOrName}` resolve by exact ID first, then by exact or case-insensitive display name (URL-decode spaces such as `Active%20Alerts`).
    - By default (`useColumnNames=false`), row `values` are keyed by column ID (for example, `c-status`). Pass `?useColumnNames=true` to key `values` by human-readable column names.
    - When `POST .../rows` specifies `keyColumns`, incoming rows whose key column values match existing rows update those rows in place; non-matching rows are inserted and their IDs are returned in `addedRowIds`.
    - Optional seeded webhooks receive asynchronous HTTP `POST` callbacks with `X-Coda-Event` and, when a secret is configured, `X-Coda-Signature: sha256=<hmac-sha256-hex>`.

## Examples

```bash
# Verify caller identity using the built-in API token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-coda-api-token" \
  https://coda.simverse/apis/v1/whoami

# Create a new doc with an initial page
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-coda-api-token" \
  -H "Content-Type: application/json" \
  -d '{
    "title": "Security Operations",
    "initialPage": {
      "name": "Runbook",
      "pageContent": {
        "type": "canvas",
        "canvasContent": {"format": "markdown", "content": "# Incident Triage"}
      }
    }
  }' \
  https://coda.simverse/apis/v1/docs

# Upsert rows by keyColumns (returns 202 Accepted with requestId and addedRowIds)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-coda-api-token" \
  -H "Content-Type: application/json" \
  -d '{
    "keyColumns": ["AlertKey"],
    "rows": [
      {
        "cells": [
          {"column": "AlertKey", "value": "AL-101"},
          {"column": "Title", "value": "Rotate staging key"},
          {"column": "Status", "value": "In Progress"}
        ]
      }
    ]
  }' \
  https://coda.simverse/apis/v1/docs/doc-ops/tables/Alerts/rows

# Filter rows by column value and return column names as keys
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer simverse-coda-api-token" \
  --data-urlencode 'query=Status:"In Progress"' \
  --data-urlencode "useColumnNames=true" \
  https://coda.simverse/apis/v1/docs/doc-ops/tables/Alerts/rows

# Push a button column on a row (records a persistent button event)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-coda-api-token" \
  https://coda.simverse/apis/v1/docs/doc-ops/tables/Alerts/rows/i-al101/buttons/Escalate
```

## Minimal Twin & Scenario Configuration

To start with an empty Coda workspace using only the built-in default API token:

```yaml
saas:
  coda: {}
```

Supported seed keys under `saas.coda`: `auth` / `tokens[]` / `api_keys[]` / `credentials[]`, `docs[]` (`id`, `name`/`title`, `owner`, `ownerName`, `workspaceId`, `folderId`, `published`, nested `pages[]` and `tables[]`), `pages[]`, `tables[]` (`id`, `docId`, `name`, `tableType`, `displayColumn`, `columns[]`, nested `rows[]`), `rows[]`, and `webhooks[]` (`id`, `docId`, `url`, `secret`, `events[]`, `active`).

```yaml
saas:
  coda:
    tokens:
      - id: tok-secops-bot
        token: coda-secops-automation-token
        owner: SecOps Automation
        email: secops-bot@acme.simverse
        tenant_id: ws-acme
    docs:
      - id: doc-ops
        name: Security Operations
        pages:
          - id: canvas-runbook
            name: Runbook
            contentFormat: markdown
            content: "# Triage Checklist"
        tables:
          - id: grid-alerts
            name: Alerts
            displayColumn: Title
            columns:
              - id: c-key
                name: AlertKey
                format:
                  type: text
              - id: c-title
                name: Title
                format:
                  type: text
              - id: c-status
                name: Status
                format:
                  type: select
              - id: c-escalate
                name: Escalate
                format:
                  type: button
            rows:
              - id: i-al101
                values:
                  AlertKey: AL-101
                  Title: Rotate staging API token
                  Status: Open
    webhooks:
      - id: wh-secops
        docId: doc-ops
        url: https://collector.simverse/coda-events
        secret: whsec_coda_secops
        events: [rows.upserted, button.pushed]
```

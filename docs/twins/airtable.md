# Airtable SaaS Twin

<span class="sv-pill">Hostnames: `airtable.simverse`, `api.airtable.simverse`</span>

The Airtable SaaS twin emulates the Airtable Web API—OAuth 2.0 token issuance, caller introspection (`whoami`), base/table/field metadata management, full record CRUD with formula filtering, sorting, pagination, and upserts, record comments, and base-level webhooks with signed notification pings (`X-Airtable-Content-MAC`).

## Authentication

All `/v0/*` API routes require an `Authorization: Bearer <token>` header carrying either a Personal Access Token (`pat...`) or an OAuth 2.0 access token minted from `POST /oauth2/v1/token`.

Requests that omit the header, use an unsupported scheme (such as `Basic` or `Token`), or present an unknown, expired, or revoked token receive `401 Unauthorized` with the standard Airtable error envelope:

```json
{
  "error": {
    "type": "AUTHENTICATION_REQUIRED",
    "message": "Authentication required"
  }
}
```

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| Personal Access Token (PAT) | `patSimverseAirtableToken` | `Authorization: Bearer patSimverseAirtableToken` |
| OAuth 2.0 Client ID | `simverse-airtable-client` | `POST /oauth2/v1/token` (HTTP Basic or form/JSON `client_id`) |
| OAuth 2.0 Client Secret | `simverse-airtable-secret` | `POST /oauth2/v1/token` (HTTP Basic or form/JSON `client_secret`) |

The OAuth 2.0 token endpoint (`POST /oauth2/v1/token`) accepts `client_credentials`, `authorization_code`, and `refresh_token` grants using either HTTP Basic credentials or form/JSON parameters, returning `access_token`, `refresh_token`, `token_type`, `expires_in`, `refresh_expires_in`, and `scope`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth2/v1/token` | Issue or refresh OAuth 2.0 Bearer access tokens |
| `GET` | `/v0/meta/whoami` | Return the authenticated user ID, email, and granted scopes |
| `GET`, `POST` | `/v0/meta/bases` | List bases (paginated via `offset`) or create a base with initial tables |
| `GET`, `POST` | `/v0/meta/bases/{baseId}/tables` | List table schemas in a base or create a new table |
| `PATCH` | `/v0/meta/bases/{baseId}/tables/{tableId}` | Update a table's `name` or `description` |
| `POST` | `/v0/meta/bases/{baseId}/tables/{tableId}/fields` | Add a field definition to a table |
| `PATCH` | `/v0/meta/bases/{baseId}/tables/{tableId}/fields/{fieldId}` | Update a field's `name` or `description` |
| `GET` | `/v0/{baseId}/{tableIdOrName}` | List records (supports `filterByFormula`, `sort[0][field]`/`sort[0][direction]`, `fields[]`, `maxRecords`, `pageSize`, `offset`, `returnFieldsByFieldId`) |
| `POST` | `/v0/{baseId}/{tableIdOrName}/listRecords` | List records with query options passed in a JSON body |
| `POST` | `/v0/{baseId}/{tableIdOrName}` | Create a single record (`{"fields": {...}}`) or batch (`{"records": [...]}` up to 10) |
| `GET` | `/v0/{baseId}/{tableIdOrName}/{recordId}` | Fetch a single record by ID |
| `PATCH`, `PUT` | `/v0/{baseId}/{tableIdOrName}` | Batch update up to 10 records, optionally with `performUpsert: {"fieldsToMergeOn": [...]}` |
| `PATCH`, `PUT` | `/v0/{baseId}/{tableIdOrName}/{recordId}` | Non-destructive (`PATCH`) or destructive (`PUT`) single-record update |
| `DELETE` | `/v0/{baseId}/{tableIdOrName}` | Batch delete up to 10 records via `?records[]=rec...` |
| `DELETE` | `/v0/{baseId}/{tableIdOrName}/{recordId}` | Delete a single record |
| `GET`, `POST` | `/v0/{baseId}/{tableIdOrName}/{recordId}/comments` | List or append comments on a record |
| `PATCH`, `DELETE` | `/v0/{baseId}/{tableIdOrName}/{recordId}/comments/{commentId}` | Edit or delete a record comment |
| `GET`, `POST` | `/v0/bases/{baseId}/webhooks` | List or register base webhooks (returns `id`, `macSecretBase64`, `expirationTime`) |
| `GET` | `/v0/bases/{baseId}/webhooks/{webhookId}/payloads` | Retrieve recorded change payloads from `?cursor=N` |
| `POST` | `/v0/bases/{baseId}/webhooks/{webhookId}/refresh` | Extend a webhook's expiration timestamp |
| `DELETE` | `/v0/bases/{baseId}/webhooks/{webhookId}` | Delete a base webhook |

!!! info "Formula Filtering & Webhook Signatures"
    - Tables in `/v0/{baseId}/{tableIdOrName}` resolve by either table ID (`tbl...`) or URL-encoded table name.
    - `filterByFormula` evaluates field references (`{Field Name}`), comparisons (`=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`), arithmetic/concatenation (`+`, `-`, `*`, `/`, `&`), and common functions including `AND`, `OR`, `NOT`, `XOR`, `IF`, `FIND`, `SEARCH`, `LOWER`, `UPPER`, `TRIM`, `LEN`, `CONCATENATE`, `LEFT`, `RIGHT`, `SUBSTITUTE`, `REGEX_MATCH`, `VALUE`, `ABS`, `SUM`, `MIN`, `MAX`, `TRUE`, `FALSE`, and `BLANK`. Invalid syntax returns `422` (`INVALID_FILTER_BY_FORMULA`).
    - When matching record mutations occur, enabled webhooks store a sequential transaction payload and send an asynchronous HTTP `POST` ping signed with `X-Airtable-Content-MAC: hmac-sha256=<hex>` using the base64-decoded `macSecretBase64` key.

## Example: Bases, Records, Formulas & Webhooks

```bash
# Verify the default PAT
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer patSimverseAirtableToken" \
  https://api.airtable.simverse/v0/meta/whoami

# Exchange OAuth 2.0 client credentials for a Bearer access token
curl --cacert simverse-ca.pem -X POST \
  -u "simverse-airtable-client:simverse-airtable-secret" \
  -d "grant_type=client_credentials" \
  https://airtable.simverse/oauth2/v1/token

# Create a base with an initial Tasks table
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer patSimverseAirtableToken" \
  -H "Content-Type: application/json" \
  -d '{"name":"Operations","tables":[{"name":"Tasks","fields":[{"name":"Title","type":"singleLineText"},{"name":"Status","type":"singleSelect"}]}]}' \
  https://api.airtable.simverse/v0/meta/bases

# Query records with filterByFormula and sorting
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer patSimverseAirtableToken" \
  --data-urlencode "filterByFormula=AND({Status}='Open',FIND('TLS',{Title}))" \
  --data-urlencode "sort[0][field]=Title" \
  --data-urlencode "sort[0][direction]=asc" \
  https://api.airtable.simverse/v0/appOps01/Tasks
```

## Minimal Twin & Scenario Configuration

To seed an empty Airtable twin with only the built-in default credentials:

```yaml
saas:
  airtable: {}
```

Supported seed keys under `saas.airtable`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `bases[]` (`id`, `name`, `permissionLevel`, `workspaceId`, nested `tables[]`), `tables[]` (`id`, `baseId`, `name`, `description`, `fields[]`, `views[]`, nested `records[]`), `records[]` (`id`, `baseId`, `tableId` or `table`, `fields`, `createdTime`, nested `comments[]`), `comments[]`, and `webhooks[]` (`id`, `baseId`, `notificationUrl`, `specification`, `macSecretBase64`).

```yaml
saas:
  airtable:
    tokens:
      - id: pat-ops-bot
        token: patOpsAutomationToken01
        owner: usrOpsBot01
        email: ops-bot@acme.simverse
        scopes: [data.records:read, data.records:write, schema.bases:read]
    bases:
      - id: appOps01
        name: Operations
        tables:
          - id: tblTasks01
            name: Tasks
            fields:
              - id: fldTitle
                name: Title
                type: singleLineText
              - id: fldStatus
                name: Status
                type: singleSelect
            records:
              - id: recTask01
                fields:
                  Title: "Rotate TLS certificates"
                  Status: "Open"
    webhooks:
      - id: achOps01
        baseId: appOps01
        notificationUrl: https://hooks.acme.simverse/airtable
        specification:
          options:
            filters:
              dataTypes: [tableData]
              recordChangeScope: tblTasks01
```

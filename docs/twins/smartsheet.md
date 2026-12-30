# Smartsheet SaaS Twin

<span class="sv-pill">Hostnames: `smartsheet.simverse`, `api.smartsheet.simverse`</span>

The Smartsheet SaaS twin emulates the Smartsheet REST API 2.0 (`https://api.smartsheet.simverse/2.0/*`)—covering OAuth 2.0 token issuance and revocation, caller profiles, workspaces, sheets and column schemas, single and batch row/cell mutations with positioning, sheet and row discussions with comments, and outbound webhooks with `Smartsheet-Hook-Challenge` verification and `Smartsheet-Hmac-SHA256` signed event delivery.

## Authentication

All `/2.0/*` endpoints (except `POST /2.0/token`) require an `Authorization: Bearer <access_token>` header carrying either a Smartsheet API access token or an OAuth 2.0 access token minted by `POST /2.0/token`.

Requests with missing headers, unsupported authentication schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Smartsheet's standard error envelope:

```json
{
  "errorCode": 1002,
  "message": "Your Access Token is invalid.",
  "refId": "simref_a1b2c3d4e5f6"
}
```

The OAuth 2.0 token endpoint (`POST /2.0/token`) supports `authorization_code`, `refresh_token`, and `client_credentials` grants. Clients may authenticate using `client_id` and `client_secret` (form-encoded, JSON, or HTTP Basic Auth) or Smartsheet's native `hash` parameter (`SHA-256` hex digest of `<client_secret>|<code>` or `<client_secret>|<refresh_token>`). Active tokens can be revoked via `DELETE /2.0/token`.

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| API Access Token | `simverse-smartsheet-token` | `Authorization: Bearer simverse-smartsheet-token` |
| OAuth 2.0 Client ID | `simverse-smartsheet-client` | `POST /2.0/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-smartsheet-secret` | `POST /2.0/token` (`client_secret`, HTTP Basic password, or `hash` secret) |

Additional access tokens, OAuth clients, and credentials can be seeded under `saas.smartsheet.tokens`, `saas.smartsheet.oauth_clients`, `saas.smartsheet.credentials`, or `saas.smartsheet.auth`.

## Supported Endpoints

List endpoints return Smartsheet's `IndexResult` pagination envelope (`pageNumber`, `pageSize`, `totalPages`, `totalCount`, `data`) and support `?page=`, `?pageSize=`, and `?includeAll=true`. Mutation endpoints return Smartsheet's `Result` envelope (`{"message": "SUCCESS", "resultCode": 0, "result": ..., "version": ...}`).

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/2.0/token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for Bearer access and refresh tokens |
| `DELETE` | `/2.0/token` | Revoke the caller's current Bearer access token |
| `GET` | `/2.0/users/me` | Return the authenticated `UserProfile` and organization account summary |
| `GET`, `POST` | `/2.0/workspaces` | List workspaces or create a new workspace |
| `GET`, `PUT`, `DELETE` | `/2.0/workspaces/{workspaceId}` | Fetch a workspace (including its sheets), rename it, or delete it |
| `POST` | `/2.0/workspaces/{workspaceId}/sheets` | Create a new sheet inside a workspace |
| `GET`, `POST` | `/2.0/sheets` | List sheets (supports `?modifiedSince=<RFC3339>`) or create a sheet with `name` and `columns[]` |
| `GET`, `PUT`, `DELETE` | `/2.0/sheets/{sheetId}` | Fetch a full sheet (supports `?rowIds=`, `?rowNumbers=`, `?columnIds=`, `?include=discussions`, `?page=`, `?pageSize=`), update sheet metadata, or delete a sheet |
| `GET`, `POST` | `/2.0/sheets/{sheetId}/columns` | List columns or add one or more columns (with optional `index` positioning) |
| `GET`, `PUT`, `DELETE` | `/2.0/sheets/{sheetId}/columns/{columnId}` | Inspect, update, reorder, or delete a non-primary column |
| `POST` | `/2.0/sheets/{sheetId}/rows` | Insert a single row object or batch array of rows (`cells: [{columnId, value}]`, `toTop`, `toBottom`, `siblingId`, `above`) |
| `GET`, `PUT`, `DELETE` | `/2.0/sheets/{sheetId}/rows/{rowId}` | Fetch, update cells/position on, or delete a single row |
| `PUT` | `/2.0/sheets/{sheetId}/rows` | Batch-update one or more rows in a single request |
| `DELETE` | `/2.0/sheets/{sheetId}/rows?ids=...` | Batch-delete comma-separated row IDs (supports `?ignoreRowsNotFound=true`) |
| `GET`, `POST` | `/2.0/sheets/{sheetId}/discussions` | List or create sheet-level discussions (with an initial comment) |
| `GET`, `POST` | `/2.0/sheets/{sheetId}/rows/{rowId}/discussions` | List or create row-level discussions |
| `GET`, `DELETE` | `/2.0/sheets/{sheetId}/discussions/{discussionId}` | Fetch or delete a discussion |
| `POST` | `/2.0/sheets/{sheetId}/discussions/{discussionId}/comments` | Append a comment to an existing discussion |
| `GET`, `POST` | `/2.0/webhooks` | List webhooks or register a new sheet webhook (`status: "NEW_NOT_VERIFIED"`, `enabled: false`) |
| `GET`, `PUT`, `DELETE` | `/2.0/webhooks/{webhookId}` | Inspect, enable/disable or update (runs challenge verification when enabling), or delete a webhook |
| `POST` | `/2.0/webhooks/{webhookId}/resetsharedsecret` | Rotate a webhook's `sharedSecret` used for HMAC-SHA256 signing |

!!! info "Webhook Challenge Verification & HMAC-SHA256 Signing"
    - Newly created webhooks start disabled with `status: "NEW_NOT_VERIFIED"` and a generated `sharedSecret`.
    - Calling `PUT /2.0/webhooks/{webhookId}` with `{"enabled": true}` sends an HTTP `POST` to `callbackUrl` containing a random `Smartsheet-Hook-Challenge` header and JSON body `{"challenge": "...", "webhookId": ...}`. The callback must respond with HTTP `2xx` echoing the identical challenge either in the `Smartsheet-Hook-Response` header or in a JSON body `{"smartsheetHookResponse": "..."}`. If verification fails, the webhook stays disabled with `status: "DISABLED_VERIFICATION_FAILED"`.
    - Subsequent matching sheet, column, row, cell, discussion, and comment events are dispatched asynchronously to `callbackUrl` with a `Smartsheet-Hmac-SHA256` header holding the lowercase hex HMAC-SHA256 digest of the raw JSON body computed with the webhook's `sharedSecret`.
    - Webhooks declared under `saas.smartsheet.webhooks` in scenario YAML are persisted directly without running a live HTTP challenge at seed time.

## Examples

```bash
# Verify identity with the built-in Bearer access token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-smartsheet-token" \
  https://api.smartsheet.simverse/2.0/users/me

# Exchange OAuth 2.0 client credentials for a Bearer access token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=client_credentials" \
  -d "client_id=simverse-smartsheet-client" \
  -d "client_secret=simverse-smartsheet-secret" \
  https://api.smartsheet.simverse/2.0/token

# Create a sheet with columns
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-smartsheet-token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Patch Tracker","columns":[{"title":"Host","type":"TEXT_NUMBER","primary":true},{"title":"Status","type":"PICKLIST","options":["Pending","Patched"]}]}' \
  https://api.smartsheet.simverse/2.0/sheets

# Add rows to the top of a sheet (replace SHEET_ID and column IDs with values returned above)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-smartsheet-token" \
  -H "Content-Type: application/json" \
  -d '[{"toTop":true,"cells":[{"columnId":6000000000000001,"value":"web-01"},{"columnId":6000000000000002,"value":"Pending"}]}]' \
  https://api.smartsheet.simverse/2.0/sheets/5000000000000001/rows

# Register and enable a sheet webhook
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse-smartsheet-token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Patch Changes","callbackUrl":"https://collector.simverse/smartsheet","scope":"sheet","scopeObjectId":5000000000000001,"events":["*.*"],"version":1}' \
  https://api.smartsheet.simverse/2.0/webhooks
```

## Minimal Twin & Scenario Configuration

To start with an empty Smartsheet twin using only the default user (`1000000000000001`) and built-in credentials:

```yaml
saas:
  smartsheet: {}
```

Supported seed keys under `saas.smartsheet`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `workspaces[]` (with optional nested `sheets[]`), `sheets[]` (with `columns[]`, optional nested `rows[]`, and `discussions[]`), `rows[]`, `discussions[]`, and `webhooks[]`.

```yaml
saas:
  smartsheet:
    tokens:
      - id: tok-secops
        token: ss_secops_scenario_token
        owner: "2000000000000002"
        email: alice@acme.simverse
    users:
      - id: 2000000000000002
        email: alice@acme.simverse
        firstName: Alice
        lastName: Chen
        admin: true
    workspaces:
      - id: 4000000000000001
        name: Security Operations
        sheets:
          - id: 5000000000000001
            name: Incident Response Tracker
            columns:
              - id: 6000000000000001
                title: Incident
                type: TEXT_NUMBER
                primary: true
              - id: 6000000000000002
                title: Status
                type: PICKLIST
                options: [Open, Mitigated, Closed]
            rows:
              - id: 7000000000000001
                cells:
                  - columnId: 6000000000000001
                    value: Rotate leaked CI token
                  - columnId: 6000000000000002
                    value: Open
            discussions:
              - id: 8000000000000001
                title: Containment Notes
                comment:
                  text: Revoking token and auditing recent API calls.
    webhooks:
      - id: 9000000000000001
        name: SOC Event Stream
        callbackUrl: https://collector.simverse/smartsheet-events
        scope: sheet
        scopeObjectId: 5000000000000001
        events: ["*.*"]
        sharedSecret: smartsheet_soc_webhook_secret
```

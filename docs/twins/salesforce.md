# Salesforce SaaS Twin

<span class="sv-pill">Hostnames: `salesforce.simverse`, `login.salesforce.simverse`</span>

The Salesforce SaaS twin emulates the Salesforce REST API (`/services/data/v{version}/*`) and OAuth 2.0 Identity endpoints (`/services/oauth2/*`)—including standard and custom (`*__c`) sObjects with authentic 18-character checksummed Salesforce IDs, external ID lookups and upserts, a SOQL query engine, the sequential Composite API with `@{referenceId.field}` variable substitution and `allOrNone` rollback, and signed outbound webhooks.

## Authentication

All Salesforce REST API endpoints (`/services/data/v{version}/*`) and the OIDC UserInfo endpoint (`/services/oauth2/userinfo`) require a Salesforce OAuth 2.0 Bearer access token:

```text
Authorization: Bearer <access_token>
```

Missing headers, unsupported schemes (such as `Basic` or `Token`), or unknown, expired, and revoked tokens return HTTP `401 Unauthorized` with Salesforce's standard error array envelope:

```json
[{"message":"Session expired or invalid","errorCode":"INVALID_SESSION_ID"}]
```

### OAuth 2.0 Token, Revocation & UserInfo Endpoints

Both `login.salesforce.simverse` and `salesforce.simverse` serve the OAuth 2.0 endpoints:

- `POST https://login.salesforce.simverse/services/oauth2/token` supports `client_credentials`, `authorization_code`, `refresh_token`, and `password` grants (form-encoded or JSON, with `client_id`/`client_secret` in the body or via HTTP Basic Auth). Successful responses return `access_token`, `instance_url` (`https://salesforce.simverse`), `token_type` (`Bearer`), `id`, `issued_at`, `signature`, `scope`, and `refresh_token` (for `authorization_code` and `password` grants).
- `POST https://login.salesforce.simverse/services/oauth2/revoke` (also accepts `GET ?token=...`) revokes an access or refresh token so subsequent API calls immediately fail with `401 INVALID_SESSION_ID`.
- `GET https://login.salesforce.simverse/services/oauth2/userinfo` returns the authenticated user's Salesforce OIDC profile and instance URLs.

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| Bearer Access Token | `00DSimverse!SalesforceAccessToken` | `Authorization: Bearer 00DSimverse!SalesforceAccessToken` |
| OAuth 2.0 Client ID | `simverse-sf-client` | `client_id` (or Basic Auth username) on `POST /services/oauth2/token` |
| OAuth 2.0 Client Secret | `simverse-sf-secret` | `client_secret` (or Basic Auth password) on `POST /services/oauth2/token` |
| Default Username | `admin@acme.simverse` | `username` for OAuth 2.0 `password` grant |
| Default Password | `SimversePassword123!` | `password` for OAuth 2.0 `password` grant |

Additional tokens, user credentials, and OAuth Connected Apps can be seeded under `saas.salesforce.auth`, `saas.salesforce.tokens`, `saas.salesforce.oauth_clients`, or `saas.salesforce.credentials`.

## Supported Endpoints

Any valid Salesforce API version prefix (`v61.0`, `v60.0`, `v59.0`, and so on) is accepted under `/services/data/v{version}/...`.

### OAuth 2.0 & Discovery

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/services/oauth2/token` | Mint OAuth 2.0 access (and refresh) tokens via `client_credentials`, `authorization_code`, `refresh_token`, or `password` grants |
| `POST`, `GET` | `/services/oauth2/revoke` | Revoke an access or refresh token (`token=...`) |
| `GET`, `POST` | `/services/oauth2/userinfo` | Return OIDC profile and REST endpoint URLs for the authenticated Bearer token |
| `GET` | `/services/data/` | List available Salesforce REST API versions (unauthenticated) |
| `GET` | `/services/data/v{ver}/` | Discover REST API resource paths for the requested version |
| `GET` | `/services/data/v{ver}/limits` | Inspect simulated organization API and storage limits |

### sObjects, SOQL & Composite API

Supported standard sObjects are `Account` (`001`), `Contact` (`003`), `Lead` (`00Q`), `Opportunity` (`006`), `Case` (`500`), and `Task` (`00T`), along with any custom `*__c` object.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/services/data/v{ver}/sobjects` | List all available standard and custom sObjects with key prefixes and resource URLs |
| `GET` | `/services/data/v{ver}/sobjects/{type}` | Return object metadata and recent items for `{type}` |
| `GET` | `/services/data/v{ver}/sobjects/{type}/describe` | Inspect full field metadata for `{type}` (including discovered custom fields) |
| `POST` | `/services/data/v{ver}/sobjects/{type}` | Create a record (`201 Created`, `{"id":"001...","success":true,"errors":[]}`) with required-field validation and an 18-char checksummed ID |
| `GET` | `/services/data/v{ver}/sobjects/{type}/{id}` | Fetch a record by 18-char or 15-char ID (supports `?fields=Id,Name,...`) |
| `PATCH` | `/services/data/v{ver}/sobjects/{type}/{id}` | Update fields on an existing record (`204 No Content`) |
| `DELETE` | `/services/data/v{ver}/sobjects/{type}/{id}` | Delete a record (`204 No Content`) |
| `GET` | `/services/data/v{ver}/sobjects/{type}/{externalIdField}/{value}` | Retrieve a record matching an external ID field (`300` if multiple records match) |
| `PATCH` | `/services/data/v{ver}/sobjects/{type}/{externalIdField}/{value}` | Upsert by external ID (`201 Created` with `"created":true` on insert; `204 No Content` on update) |
| `DELETE` | `/services/data/v{ver}/sobjects/{type}/{externalIdField}/{value}` | Delete a record matching an external ID field (`204 No Content`) |
| `GET` | `/services/data/v{ver}/query?q=...` | Execute a SOQL query (`SELECT`, `COUNT()`, `FIELDS(ALL)`, parent lookups such as `Account.Name`, `WHERE` with `=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `LIKE`, `IN`, `NOT IN`, `AND`, `OR`, `NOT`, parentheses, `ORDER BY ... ASC\|DESC`, `LIMIT`, `OFFSET`) |
| `POST` | `/services/data/v{ver}/composite` | Execute up to 25 sequential subrequests with `@{referenceId.field}` / `@{referenceId.records[0].Id}` substitution and optional `allOrNone` transactional rollback |

!!! info "Derived Fields & Outbound Webhooks"
    - **Standard Object Semantics:** `Contact` and `Lead` automatically compute `Name` from `FirstName` + `LastName`, `Opportunity` updates `IsClosed`/`IsWon` when `StageName` transitions to `Closed Won` or `Closed Lost`, and `Case` auto-generates sequential 8-digit `CaseNumber` values.
    - **Outbound Webhooks:** Seeded webhooks under `saas.salesforce.webhooks` receive asynchronous `POST` payloads for `{sObject}.created`, `{sObject}.updated`, and `{sObject}.deleted` events with `X-Salesforce-Event`, `X-Salesforce-Organization-Id`, and `X-Salesforce-Signature` (base64 HMAC-SHA256 of the raw JSON body).

## Examples

```bash
# Exchange OAuth 2.0 client credentials for a fresh Bearer token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=client_credentials&client_id=simverse-sf-client&client_secret=simverse-sf-secret" \
  https://login.salesforce.simverse/services/oauth2/token

# Create an Account using the built-in default Bearer token
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer 00DSimverse!SalesforceAccessToken" \
  -H "Content-Type: application/json" \
  -d '{"Name":"Acme Security","Industry":"Technology","AnnualRevenue":12000000,"External_Id__c":"ERP-ACME-01"}' \
  https://salesforce.simverse/services/data/v61.0/sobjects/Account

# Upsert an Account by external ID
curl --cacert simverse-ca.pem -X PATCH \
  -H "Authorization: Bearer 00DSimverse!SalesforceAccessToken" \
  -H "Content-Type: application/json" \
  -d '{"Name":"Acme Security","Phone":"+1-555-0199"}' \
  https://salesforce.simverse/services/data/v61.0/sobjects/Account/External_Id__c/ERP-ACME-01

# Query Accounts with SOQL
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer 00DSimverse!SalesforceAccessToken" \
  --data-urlencode "q=SELECT Id, Name, AnnualRevenue FROM Account WHERE Industry = 'Technology' ORDER BY AnnualRevenue DESC LIMIT 10" \
  https://salesforce.simverse/services/data/v61.0/query

# Create an Account and linked Contact atomically with the Composite API
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer 00DSimverse!SalesforceAccessToken" \
  -H "Content-Type: application/json" \
  -d '{
    "allOrNone": true,
    "compositeRequest": [
      {
        "method": "POST",
        "url": "/services/data/v61.0/sobjects/Account",
        "referenceId": "refAccount",
        "body": {"Name": "Globex Corp", "Industry": "Manufacturing"}
      },
      {
        "method": "POST",
        "url": "/services/data/v61.0/sobjects/Contact",
        "referenceId": "refContact",
        "body": {"FirstName": "Hank", "LastName": "Scorpio", "AccountId": "@{refAccount.id}"}
      }
    ]
  }' \
  https://salesforce.simverse/services/data/v61.0/composite
```

## Minimal Twin & Scenario Configuration

To start with the built-in OAuth credentials and empty standard sObjects:

```yaml
saas:
  salesforce: {}
```

Supported seed keys under `saas.salesforce`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `accounts[]`, `contacts[]`, `leads[]`, `opportunities[]`, `cases[]`, `tasks[]`, `custom_objects[]`, `sobjects` (map of `sObjectType -> records[]`, including custom `*__c` objects), and `webhooks[]` (`id`, `url`, `secret`, `events[]`, `active`).

```yaml
saas:
  salesforce:
    auth:
      tokens:
        - id: tok-crm-sync
          owner: crm-sync@acme.simverse
          token: 00DSimverse!CrmSyncToken
    accounts:
      - Id: 001000000000001AAA
        Name: Acme Security
        Industry: Technology
        AnnualRevenue: 12000000
        External_Id__c: ERP-ACME-01
    contacts:
      - FirstName: Alice
        LastName: Nguyen
        Email: alice@acme.simverse
        AccountId: 001000000000001AAA
    opportunities:
      - Name: Annual Platform Renewal
        StageName: Proposal/Price Quote
        CloseDate: "2026-12-31"
        Amount: 185000
        AccountId: 001000000000001AAA
    custom_objects:
      - name: Deployment_Asset__c
        label: Deployment Asset
        label_plural: Deployment Assets
    sobjects:
      Deployment_Asset__c:
        - Name: FW-PROD-01
          Region__c: us-east-1
    webhooks:
      - id: wh-crm-audit
        url: https://collector.simverse/salesforce-events
        secret: sf_webhook_signing_secret
        events: [Account.created, Opportunity.updated]
```

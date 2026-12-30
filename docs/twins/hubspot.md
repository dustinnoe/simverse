# HubSpot SaaS Twin

<span class="sv-pill">Hostnames: `hubspot.simverse`, `api.hubapi.simverse`</span>

The HubSpot SaaS twin emulates the HubSpot CRM API v3, Associations API v4, OAuth 2.0 v1 token lifecycle, and Webhooks API v3 (`https://api.hubapi.simverse/...`). It supports stateful CRUD, `?idProperty=email` contact lookups, batch create/read/update/archive operations, structured `filterGroups` search with sorting and cursor pagination, bidirectional object associations, pipelines and owners, and real signed batch webhook deliveries.

## Authentication

All `/crm/*` and `/webhooks/*` endpoints require a valid HubSpot Private App token (`pat-na1-...`) or OAuth 2.0 access token passed in the `Authorization` header:

- **Bearer token:** `Authorization: Bearer <pat_or_oauth_token>`

Requests with a missing `Authorization` header, an unsupported scheme (such as `Basic` or `Token`), an unknown or revoked token, or an OAuth refresh token receive HTTP `401 Unauthorized` with HubSpot's documented error envelope:

```json
{"status":"error","message":"Authentication credentials not found.","category":"INVALID_AUTHENTICATION"}
```

### OAuth 2.0 Endpoints

HubSpot OAuth 2.0 token exchanges are handled at `POST /oauth/v1/token` using `application/x-www-form-urlencoded` (or JSON) payloads with `grant_type` set to `authorization_code`, `refresh_token`, or `client_credentials`. Issued access tokens (`hs-at-...`) expire after `1800` seconds and can be inspected via `GET /oauth/v1/access-tokens/{token}`; refresh tokens (`hs-rt-...`) can be revoked via `DELETE /oauth/v1/refresh-tokens/{token}`.

### Built-in Default Credentials

| Credential Type | Identifier / Key | Value / Secret | Usage |
| :--- | :--- | :--- | :--- |
| Private App Token | `default-hubspot-pat` | `pat-na1-simverse-hubspot-token` | `Authorization: Bearer pat-na1-simverse-hubspot-token` |
| OAuth 2.0 Client | `simverse-hubspot-client` | `simverse-hubspot-secret` | `POST /oauth/v1/token` (`client_id` + `client_secret`) |

Additional tokens, API keys, and OAuth clients can be seeded under `saas.hubspot.tokens`, `saas.hubspot.api_keys`, `saas.hubspot.oauth_clients`, `saas.hubspot.credentials`, or `saas.hubspot.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-hubspot","status":"ok","portal_id":12345678}`) |
| `POST` | `/oauth/v1/token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for persistent access and refresh tokens |
| `GET` | `/oauth/v1/access-tokens/{token}` | Inspect metadata, scopes, `hub_id`, and remaining TTL for an active access token (`404` if invalid/revoked) |
| `DELETE` | `/oauth/v1/refresh-tokens/{token}` | Revoke an OAuth refresh token (`204 No Content`; subsequent refresh exchanges fail) |
| `GET`, `POST` | `/crm/v3/objects/{objectType}` | List (`limit`, `after`, `properties`, `archived`, `associations`) or create `contacts`, `companies`, `deals`, or `tickets` (supports inline `associations` and enforces unique contact emails with `409 Conflict`) |
| `GET`, `PATCH`, `DELETE` | `/crm/v3/objects/{objectType}/{id}` | Retrieve, update properties, or archive (`204`) a CRM object; supports `?idProperty=email` (case-insensitive on contacts) and `?properties=...` |
| `POST` | `/crm/v3/objects/{objectType}/batch/create` | Create up to 100 objects in a single batch (`201` or `207` on partial conflict) |
| `POST` | `/crm/v3/objects/{objectType}/batch/read` | Fetch multiple objects by `id` or `idProperty` (`200` or `207` when some IDs are missing) |
| `POST` | `/crm/v3/objects/{objectType}/batch/update` | Update properties across multiple objects in one request |
| `POST` | `/crm/v3/objects/{objectType}/batch/archive` | Archive multiple objects by ID (`204 No Content`) |
| `POST` | `/crm/v3/objects/{objectType}/search` | Filter with OR-ed `filterGroups` and AND-ed `filters` (`EQ`, `NEQ`, `CONTAINS_TOKEN`, `NOT_CONTAINS_TOKEN`, `GT`, `GTE`, `LT`, `LTE`, `BETWEEN`, `HAS_PROPERTY`, `NOT_HAS_PROPERTY`, `IN`, `NOT_IN`), full-text `query`, `sorts`, `properties`, `limit`, and `after` |
| `GET` | `/crm/v4/objects/{fromType}/{fromId}/associations/{toType}` | List v4 associations from one CRM object to all linked objects of `toType` |
| `GET`, `PUT`, `DELETE` | `/crm/v4/objects/{fromType}/{fromId}/associations/{toType}/{toId}` | Inspect, create/replace (bidirectional, with `HUBSPOT_DEFINED` or labeled `USER_DEFINED` types), or delete an association |
| `PUT` | `/crm/v4/objects/{fromType}/{fromId}/associations/default/{toType}/{toId}` | Create a default unlabeled `HUBSPOT_DEFINED` association between two objects |
| `GET`, `POST` | `/crm/v3/pipelines/{objectType}` | List pipelines (includes built-in `default` Sales Pipeline for `deals` and `0` Support Pipeline for `tickets`) or create a custom pipeline |
| `GET`, `PATCH`, `DELETE` | `/crm/v3/pipelines/{objectType}/{pipelineId}` | Retrieve, update stages/labels, or archive a pipeline |
| `GET` | `/crm/v3/owners` | List CRM owners (filterable by `?email=` and `?archived=`; includes built-in owner `101` when none are seeded) |
| `GET` | `/crm/v3/owners/{ownerId}` | Retrieve a single CRM owner by ID |
| `GET`, `PUT`, `DELETE` | `/webhooks/v3/{appId}/settings` | Read, configure (`targetUrl`, `throttling`), or delete app-level webhook delivery settings |
| `GET`, `POST` | `/webhooks/v3/{appId}/subscriptions` | List or create webhook event subscriptions (`contact.creation`, `contact.propertyChange`, `contact.deletion`, `deal.creation`, `object.associationChange`, `*`, etc.) |
| `GET`, `PATCH`, `DELETE` | `/webhooks/v3/{appId}/subscriptions/{subId}` | Inspect, toggle `active` / update `propertyName`, or delete a webhook subscription |

!!! info "Outbound Webhook Signatures"
    When CRM object mutations (`*.creation`, `*.propertyChange`, `*.deletion`) or association changes (`object.associationChange`) match active subscriptions with a resolved `targetUrl`, the twin asynchronously sends an HTTP `POST` containing a HubSpot batch JSON array (`[...]`). Each request includes `X-HubSpot-Request-Timestamp` (Unix milliseconds), `X-HubSpot-Signature-Version: v3`, and `X-HubSpot-Signature-v3`, computed as standard Base64 HMAC-SHA256 over `"POST" + targetUrl + rawJsonBody + timestamp` using the subscription or app secret (defaulting to `simverse-hubspot-secret`).

## Examples

```bash
# Exchange OAuth 2.0 client credentials for an access token
curl --cacert simverse-ca.pem -X POST https://api.hubapi.simverse/oauth/v1/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials" \
  -d "client_id=simverse-hubspot-client" \
  -d "client_secret=simverse-hubspot-secret"

# Create a contact using the built-in Private App token
curl --cacert simverse-ca.pem -X POST https://api.hubapi.simverse/crm/v3/objects/contacts \
  -H "Authorization: Bearer pat-na1-simverse-hubspot-token" \
  -H "Content-Type: application/json" \
  -d '{"properties":{"email":"alice@acme.simverse","firstname":"Alice","lastname":"Chen","lifecyclestage":"customer"}}'

# Look up the contact by email using idProperty=email
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer pat-na1-simverse-hubspot-token" \
  "https://api.hubapi.simverse/crm/v3/objects/contacts/alice@acme.simverse?idProperty=email&properties=email,firstname,lifecyclestage"

# Search deals with filterGroups and descending sort
curl --cacert simverse-ca.pem -X POST https://api.hubapi.simverse/crm/v3/objects/deals/search \
  -H "Authorization: Bearer pat-na1-simverse-hubspot-token" \
  -H "Content-Type: application/json" \
  -d '{"filterGroups":[{"filters":[{"propertyName":"amount","operator":"GT","value":"25000"}]}],"sorts":[{"propertyName":"amount","direction":"DESCENDING"}],"limit":10}'

# Associate contact 101 with company 201 using Associations v4
curl --cacert simverse-ca.pem -X PUT \
  https://api.hubapi.simverse/crm/v4/objects/contacts/101/associations/companies/201 \
  -H "Authorization: Bearer pat-na1-simverse-hubspot-token" \
  -H "Content-Type: application/json" \
  -d '[{"associationCategory":"HUBSPOT_DEFINED","associationTypeId":1}]'

# Register a webhook subscription for contact creation events
curl --cacert simverse-ca.pem -X POST https://api.hubapi.simverse/webhooks/v3/1001/subscriptions \
  -H "Authorization: Bearer pat-na1-simverse-hubspot-token" \
  -H "Content-Type: application/json" \
  -d '{"eventType":"contact.creation","active":true,"targetUrl":"https://collector.simverse/hubspot"}'
```

## Minimal Twin & Scenario Configuration

To start with an empty HubSpot twin using only the built-in Private App token (`pat-na1-simverse-hubspot-token`) and OAuth client (`simverse-hubspot-client` / `simverse-hubspot-secret`):

```yaml
saas:
  hubspot: {}
```

Supported seed keys under `saas.hubspot`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `contacts[]`, `companies[]`, `deals[]`, `tickets[]`, `associations[]`, `pipelines[]`, `owners[]`, `webhook_settings[]`, and `webhooks[]` (or `webhook_subscriptions[]`).

```yaml
saas:
  hubspot:
    tokens:
      - pat-na1-acme-revops-token
    owners:
      - id: "301"
        email: revops@acme.simverse
        firstName: Jordan
        lastName: Lee
    companies:
      - id: "201"
        name: Acme Corp
        domain: acme.simverse
        industry: COMPUTER_SOFTWARE
    contacts:
      - id: "101"
        email: alice@acme.simverse
        firstname: Alice
        lastname: Chen
        lifecyclestage: customer
    deals:
      - id: "401"
        dealname: Annual Enterprise Renewal
        amount: "85000"
        pipeline: default
        dealstage: contractsent
        hubspot_owner_id: "301"
    associations:
      - from_type: contacts
        from_id: "101"
        to_type: companies
        to_id: "201"
      - from_type: deals
        from_id: "401"
        to_type: companies
        to_id: "201"
    webhooks:
      - app_id: "1001"
        eventType: contact.propertyChange
        propertyName: lifecyclestage
        active: true
        targetUrl: https://collector.simverse/hubspot-events
```

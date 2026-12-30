# Shippo SaaS Twin

<span class="sv-pill">Hostnames: `shippo.simverse`, `api.goshippo.simverse`</span>

The Shippo SaaS twin emulates the Shippo Shipping API v1—addresses, parcels, multi-carrier shipments and rate generation (USPS, UPS, FedEx), shipping label transactions, package tracking progression, OAuth 2.0 token exchange, and HMAC-SHA256 signed outbound webhooks. Both standard paths (`/shipments`) and trailing-slash Django-style paths (`/shipments/`) are accepted transparently.

## Authentication

All API endpoints strictly enforce Shippo's documented authentication schemes:

1. **Shippo API Token (Primary):**

```text
Authorization: ShippoToken <shippo_test_...>
```

2. **OAuth 2.0 Access Token:**

```text
Authorization: Bearer <oauth_token>
```

Requests that omit the `Authorization` header, use an unsupported scheme (such as `Basic` or a bare token), pass a ShippoToken with `Bearer` (or an OAuth token with `ShippoToken`), or supply an unknown, revoked, or expired token return HTTP `401` with Shippo's exact error payload:

```json
{"detail":"Invalid token."}
```

To mint OAuth 2.0 access and refresh tokens dynamically, send a `POST` request to `/oauth/access_token` (or `/oauth/token`) using `grant_type=authorization_code`, `grant_type=client_credentials`, or `grant_type=refresh_token`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Shippo API Token | `shippo_test_simverse_token` | `Authorization: ShippoToken shippo_test_simverse_token` |
| OAuth 2.0 Bearer Token | `simverse_shippo_oauth_token` | `Authorization: Bearer simverse_shippo_oauth_token` |
| OAuth 2.0 Client | `simverse-shippo-client` / `simverse-shippo-secret` | `POST /oauth/access_token` (`client_id` / `client_secret`) |
| Default Webhook Signing Secret | `simverse-shippo-webhook-secret` | Verifies `Shippo-Auth-Signature` (`t=<ts>,v1=<hex-hmac-sha256>`) |

Custom credentials can be seeded under `saas.shippo.tokens`, `saas.shippo.api_keys`, `saas.shippo.oauth_clients`, `saas.shippo.credentials`, or `saas.shippo.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated service health probe (`{"status":"ok","service":"shippo"}`) |
| `POST` | `/oauth/access_token` | RFC 6749 OAuth 2.0 token exchange (`authorization_code`, `client_credentials`, `refresh_token`) minting persistent `shippo_oauth_...` Bearer tokens |
| `GET`, `POST` | `/addresses` | List (supports `?country=`, `?city=`, `?email=`, `?page=`, `?results=`) or create shipping addresses (`validate: true` populates `validation_results`) |
| `GET` | `/addresses/{object_id}` | Retrieve a single address by `object_id` |
| `GET` | `/addresses/{object_id}/validate` | Validate an existing address and populate `validation_results` |
| `GET`, `POST` | `/parcels` | List or create parcel dimensions and weights (accepts string or numeric values) |
| `GET` | `/parcels/{object_id}` | Retrieve a single parcel by `object_id` |
| `GET`, `POST` | `/shipments` | List or create shipments from stored address/parcel IDs or inline objects; auto-generates weight- and route-aware USPS, UPS, and FedEx `rates[]` |
| `GET` | `/shipments/{object_id}` | Retrieve a shipment and its generated rates |
| `GET` | `/shipments/{object_id}/rates` | Paginated list of rates for a shipment (supports `?provider=USPS\|UPS\|FedEx` and optional `/{currency}` conversion) |
| `GET` | `/rates/{object_id}` | Retrieve a single carrier rate by `object_id` |
| `GET`, `POST` | `/transactions` | List (supports `?rate=`, `?object_status=`, `?tracking_status=`) or purchase a shipping label from a `rate` ID or an inline instant `shipment`; generates `tracking_number` and `label_url`, registers a `PRE_TRANSIT` track, and fires `transaction_created` |
| `GET` | `/transactions/{object_id}` | Retrieve a single shipping label transaction |
| `GET`, `POST` | `/tracks` | List tracked packages (`?carrier=`, `?status=`) or register/append a tracking status event (`UNKNOWN`, `PRE_TRANSIT`, `TRANSIT`, `DELIVERED`, `RETURNED`, `FAILURE`) and fire `track_updated` |
| `GET`, `PATCH` | `/tracks/{carrier}/{tracking_number}` | Inspect tracking history or progress a package's tracking status for workflow testing (syncs matching transactions and fires `track_updated`) |
| `GET`, `POST` | `/webhooks` | List (`?event=`, `?active=`) or register outbound webhook subscriptions (`all`, `transaction_created`, `transaction_updated`, `track_updated`, `batch_created`, `batch_purchased`) |
| `GET`, `PUT`, `DELETE` | `/webhooks/{id}` | Inspect, update, or remove a webhook subscription |

### Outbound Webhooks

When a shipping label is purchased (`transaction_created`) or a tracking record is registered or updated (`track_updated`), the twin delivers a JSON envelope (`{"event": "...", "test": true, "data": {...}}`) via HTTP `POST` to every active matching webhook with Shippo's documented signature header:

- `Shippo-Auth-Signature`: `t=<unix_timestamp>,v1=<hex_hmac_sha256>` computed over `<unix_timestamp>.<raw_request_body>` using the webhook's `secret` (or `simverse-shippo-webhook-secret` if unset)
- `X-Shippo-Event`: event name (`transaction_created`, `track_updated`)

## Examples

```bash
# 1. Create a shipment with inline addresses and parcel to get USPS/UPS/FedEx rates
curl --cacert simverse-ca.pem -X POST https://api.goshippo.simverse/shipments \
  -H "Authorization: ShippoToken shippo_test_simverse_token" \
  -H "Content-Type: application/json" \
  -d '{
    "address_from": {
      "name": "Acme Warehouse",
      "street1": "215 Clayton St.",
      "city": "San Francisco",
      "state": "CA",
      "zip": "94117",
      "country": "US"
    },
    "address_to": {
      "name": "Alice Mercer",
      "street1": "965 Mission St.",
      "city": "Austin",
      "state": "TX",
      "zip": "78701",
      "country": "US"
    },
    "parcels": [{
      "length": "10",
      "width": "6",
      "height": "4",
      "distance_unit": "in",
      "weight": "2.5",
      "mass_unit": "lb"
    }]
  }'

# 2. Purchase a shipping label from a returned rate object_id (triggers transaction_created webhook)
curl --cacert simverse-ca.pem -X POST https://api.goshippo.simverse/transactions \
  -H "Authorization: ShippoToken shippo_test_simverse_token" \
  -H "Content-Type: application/json" \
  -d '{
    "rate": "<rate_object_id>",
    "label_file_type": "PDF"
  }'

# 3. Advance tracking from PRE_TRANSIT -> TRANSIT -> DELIVERED (triggers track_updated webhook)
curl --cacert simverse-ca.pem -X PATCH \
  https://api.goshippo.simverse/tracks/usps/<tracking_number> \
  -H "Authorization: ShippoToken shippo_test_simverse_token" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "DELIVERED",
    "status_details": "Delivered at front reception desk"
  }'

# 4. Exchange OAuth 2.0 credentials for a Bearer token and list webhooks
curl --cacert simverse-ca.pem -X POST https://shippo.simverse/oauth/access_token \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "simverse-shippo-client",
    "client_secret": "simverse-shippo-secret"
  }'

curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse_shippo_oauth_token" \
  https://api.goshippo.simverse/webhooks
```

## Minimal Twin & Scenario Configuration

To start with built-in ShippoToken and OAuth 2.0 credentials and an empty shipping ledger:

```yaml
saas:
  shippo: {}
```

Supported seed keys under `saas.shippo`: `auth` / `tokens` / `api_keys` / `oauth_clients` / `credentials`, `addresses[]`, `parcels[]`, `shipments[]`, `rates[]`, `transactions[]`, `tracks[]`, and `webhooks[]`.

```yaml
saas:
  shippo:
    tokens:
      - shippo_test_acme_fulfillment
    addresses:
      - object_id: addr_warehouse_austin
        name: Acme Austin Fulfillment
        street1: 100 Logistics Pkwy
        city: Austin
        state: TX
        zip: "78701"
        country: US
      - object_id: addr_customer_alice
        name: Alice Mercer
        street1: 42 Pine St
        city: Portland
        state: OR
        zip: "97204"
        country: US
    parcels:
      - object_id: parcel_std_box
        length: "10"
        width: "8"
        height: "4"
        distance_unit: in
        weight: "2.5"
        mass_unit: lb
    shipments:
      - object_id: ship_order_1001
        address_from: addr_warehouse_austin
        address_to: addr_customer_alice
        parcels:
          - parcel_std_box
        metadata: "order:1001"
    webhooks:
      - id: wh_fulfillment_events
        url: https://erp.simverse/hooks/shippo
        event: all
        active: true
```

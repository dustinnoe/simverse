# Shopify SaaS Twin

<span class="sv-pill">Hostnames: `shopify.simverse`, `store.myshopify.simverse`</span>

The Shopify SaaS twin emulates the Shopify Admin REST API (`/admin/api/{version}/...`), the Admin GraphQL API (`POST /admin/api/{version}/graphql.json`), OAuth 2.0 access token exchange (`POST /admin/oauth/access_token`), and HMAC-SHA256 signed outbound webhooks. Any version segment (such as `2024-10`, `2025-01`, or `2025-04`) is accepted and echoed in the `X-Shopify-API-Version` response header.

## Authentication

All Admin REST and GraphQL routes under `/admin/api/{version}/...` strictly enforce Shopify's documented custom access-token header:

```text
X-Shopify-Access-Token: <shpat_...>
```

Requests that omit `X-Shopify-Access-Token`—including requests that send only `Authorization: Bearer <token>`—or supply an unknown, revoked, or expired token return HTTP `401` with Shopify's exact error payload:

```json
{"errors":"[API] Invalid API key or access token (unrecognized login or wrong password)"}
```

To obtain a new `shpat_...` access token dynamically, exchange OAuth 2.0 credentials against `POST /admin/oauth/access_token` with `client_id`, `client_secret`, and `code` (JSON or `application/x-www-form-urlencoded`).

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Admin API Access Token | `shpat_simverse_shopify_token` | `X-Shopify-Access-Token: shpat_simverse_shopify_token` |
| OAuth 2.0 Client | `simverse-shopify-client` / `simverse-shopify-secret` | `POST /admin/oauth/access_token` (`client_id` / `client_secret`) |
| Default Webhook Signing Secret | `simverse-shopify-secret` | Verifies `X-Shopify-Hmac-Sha256` (`base64(HMAC-SHA256)`) |

Additional access tokens and OAuth clients can be seeded under `saas.shopify.tokens`, `saas.shopify.api_keys`, `saas.shopify.oauth_clients`, `saas.shopify.credentials`, or `saas.shopify.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health check (`{"status":"ok","service":"shopify"}`) |
| `POST` | `/admin/oauth/access_token` | Exchange `client_id`, `client_secret`, and `code` for a persistent `shpat_...` token (`{"access_token":"shpat_...","scope":"..."}`) |
| `GET` | `/admin/api/{v}/shop.json` | Retrieve store metadata (`name`, `myshopify_domain`, `currency`, `primary_location_id`) |
| `GET`, `POST` | `/admin/api/{v}/products.json` | List (supports `ids`, `status`, `vendor`, `product_type`, `handle`, `title`, `since_id`, `limit`) or create products with variants |
| `GET` | `/admin/api/{v}/products/count.json` | Return total product count |
| `GET`, `PUT`, `DELETE` | `/admin/api/{v}/products/{id}.json` | Fetch, update, or delete a product (emits `products/update` and `products/delete`) |
| `GET`, `PUT` | `/admin/api/{v}/variants/{id}.json` | Inspect or update a variant's price, SKU, options, or stock quantity |
| `GET` | `/admin/api/{v}/locations.json` | List active inventory and fulfillment locations |
| `GET` | `/admin/api/{v}/locations/{id}.json` | Retrieve a single location by ID |
| `GET` | `/admin/api/{v}/inventory_levels.json` | List inventory levels (supports `inventory_item_ids`, `location_ids`, `limit`) |
| `POST` | `/admin/api/{v}/inventory_levels/set.json` | Set exact `available` stock for `(location_id, inventory_item_id)` and sync variant `inventory_quantity` |
| `POST` | `/admin/api/{v}/inventory_levels/adjust.json` | Apply an `available_adjustment` delta to `(location_id, inventory_item_id)` and sync variant `inventory_quantity` |
| `GET`, `POST` | `/admin/api/{v}/customers.json` | List or create customers (enforces unique email and required identity fields) |
| `GET` | `/admin/api/{v}/customers/search.json` | Search customers by `?query=...` (supports field filters such as `email:`, `tag:`, `state:`, `first_name:`, and free text) |
| `GET`, `PUT`, `DELETE` | `/admin/api/{v}/customers/{id}.json` | Retrieve, update, or delete a customer |
| `GET`, `POST` | `/admin/api/{v}/orders.json` | List (supports `status`, `financial_status`, `fulfillment_status`, `name`, `ids`, `since_id`, `limit`) or create orders with auto-assigned order numbers (`#1001`) |
| `GET`, `PUT`, `DELETE` | `/admin/api/{v}/orders/{id}.json` | Retrieve, update (`note`, `tags`, `email`, addresses, statuses), or delete an order |
| `POST` | `/admin/api/{v}/orders/{id}/cancel.json` | Cancel an order (`cancelled_at`, `cancel_reason`, financial status transition) and fire `orders/cancelled` |
| `POST` | `/admin/api/{v}/orders/{id}/close.json` | Close an order (`closed_at`) |
| `GET`, `POST` | `/admin/api/{v}/orders/{id}/fulfillments.json` | List or create order fulfillments; updates `fulfillment_status` to `fulfilled` (or `partial`) and fires `orders/fulfilled` |
| `GET`, `POST` | `/admin/api/{v}/orders/{id}/refunds.json` | List or create refunds; updates `financial_status` to `partially_refunded` or `refunded` |
| `GET`, `POST` | `/admin/api/{v}/webhooks.json` | List or register outbound webhook subscriptions by `topic` and `address` |
| `GET`, `DELETE` | `/admin/api/{v}/webhooks/{id}.json` | Inspect or delete a webhook subscription |
| `POST` | `/admin/api/{v}/graphql.json` | Admin GraphQL API supporting `shop`, `products`, `product`, `orders`, `order`, `customers`, `customer`, `productCreate`, and `orderUpdate` |

### Outbound Webhooks

When matching domain events occur (such as `orders/create`, `orders/updated`, `orders/cancelled`, `orders/fulfilled`, `fulfillments/create`, `refunds/create`, `products/create`, `products/update`, `products/delete`, `customers/create`, `customers/update`, or `inventory_levels/update`), the twin dispatches signed JSON payloads via HTTP `POST` with Shopify's documented headers:

- `X-Shopify-Topic`: subscribed event topic (for example, `orders/fulfilled`)
- `X-Shopify-Shop-Domain`: store's `myshopify_domain` (for example, `store.myshopify.simverse`)
- `X-Shopify-Hmac-Sha256`: Base64-encoded HMAC-SHA256 digest of the raw request body using the webhook secret (or shop/default client secret `simverse-shopify-secret`)
- `X-Shopify-API-Version`: API version associated with the subscription
- `X-Shopify-Webhook-Id`: unique UUIDv7 delivery identifier

## Examples

```bash
# Inspect shop metadata using the built-in access token
curl --cacert simverse-ca.pem \
  -H "X-Shopify-Access-Token: shpat_simverse_shopify_token" \
  https://store.myshopify.simverse/admin/api/2025-01/shop.json

# Exchange OAuth 2.0 credentials for a new shpat_ access token
curl --cacert simverse-ca.pem -X POST \
  https://store.myshopify.simverse/admin/oauth/access_token \
  -H "Content-Type: application/json" \
  -d '{
    "client_id": "simverse-shopify-client",
    "client_secret": "simverse-shopify-secret",
    "code": "sim-auth-code-001"
  }'

# Create a product with an initial variant
curl --cacert simverse-ca.pem -X POST \
  https://store.myshopify.simverse/admin/api/2025-01/products.json \
  -H "X-Shopify-Access-Token: shpat_simverse_shopify_token" \
  -H "Content-Type: application/json" \
  -d '{
    "product": {
      "title": "Field Jacket",
      "vendor": "Simverse Supply",
      "variants": [
        {"title": "Medium", "price": "189.00", "sku": "FJ-M", "inventory_quantity": 20}
      ]
    }
  }'

# Create an order and fulfill it
curl --cacert simverse-ca.pem -X POST \
  https://store.myshopify.simverse/admin/api/2025-01/orders.json \
  -H "X-Shopify-Access-Token: shpat_simverse_shopify_token" \
  -H "Content-Type: application/json" \
  -d '{
    "order": {
      "email": "alice@acme.simverse",
      "line_items": [{"title": "Field Jacket", "quantity": 1, "price": "189.00"}]
    }
  }'

curl --cacert simverse-ca.pem -X POST \
  https://store.myshopify.simverse/admin/api/2025-01/orders/5001/fulfillments.json \
  -H "X-Shopify-Access-Token: shpat_simverse_shopify_token" \
  -H "Content-Type: application/json" \
  -d '{"fulfillment":{"tracking_company":"UPS","tracking_number":"1Z999AA10123456784"}}'

# Query orders through the Admin GraphQL API
curl --cacert simverse-ca.pem -X POST \
  https://store.myshopify.simverse/admin/api/2025-01/graphql.json \
  -H "X-Shopify-Access-Token: shpat_simverse_shopify_token" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ shop { name myshopifyDomain } orders(first: 5) { nodes { id name displayFinancialStatus displayFulfillmentStatus } } }"}'
```

## Minimal Twin & Scenario Configuration

To start with the default `Simverse Store`, a primary warehouse location, and built-in credentials:

```yaml
saas:
  shopify: {}
```

Supported seed keys under `saas.shopify`: `auth` / `tokens` / `api_keys` / `oauth_clients` / `credentials`, `shop`, `locations[]`, `products[]` (with inline `variants[]`), `inventory_levels[]`, `customers[]`, `orders[]`, and `webhooks[]`.

```yaml
saas:
  shopify:
    tokens:
      - shpat_acme_fulfillment_bot
    shop:
      name: Acme Commerce
      email: ops@store.myshopify.simverse
      currency: USD
      webhook_secret: acme_shopify_webhook_secret
    locations:
      - id: 10001
        name: Austin Fulfillment Center
        city: Austin
        country_code: US
        active: true
    products:
      - title: Mechanical Keyboard
        vendor: Acme Hardware
        product_type: Peripherals
        variants:
          - title: Tactile
            price: "149.99"
            sku: ACME-KB-TAC
            inventory_quantity: 50
    customers:
      - first_name: Alice
        last_name: Mercer
        email: alice@acme.simverse
        tags: vip
    orders:
      - email: alice@acme.simverse
        line_items:
          - title: Mechanical Keyboard
            quantity: 1
            price: "149.99"
    webhooks:
      - topic: orders/fulfilled
        address: https://erp.simverse/hooks/shopify
        format: json
```

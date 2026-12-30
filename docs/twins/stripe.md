# Stripe SaaS Twin

<span class="sv-pill">Hostnames: `stripe.simverse`, `api.stripe.simverse`</span>

The Stripe SaaS twin emulates the Stripe REST API v1 (`https://api.stripe.simverse/v1/...`)—covering Bearer and HTTP Basic API key authentication, both `application/x-www-form-urlencoded` (including nested bracket notation such as `metadata[order_id]=123` and `items[0][price]=...`) and JSON request bodies, `Idempotency-Key` response caching, `Stripe-Account` scoping, full lifecycle state transitions across payments, checkout, subscriptions, and invoices, and real HMAC-SHA256 signed outbound webhooks.

## Authentication

All `/v1/*` endpoints require a valid Stripe API key presented using either of Stripe's two documented mechanisms:

- **Bearer token:** `Authorization: Bearer <api_key>`
- **HTTP Basic Auth:** `Authorization: Basic base64("<api_key>:")` (API key as the username with an empty password, matching `curl -u <api_key>:`)

Requests with a missing `Authorization` header, an unsupported scheme, a non-empty Basic Auth password, or an unknown, expired, or revoked key receive HTTP `401 Unauthorized` with Stripe's documented error envelope:

```json
{"error":{"type":"invalid_request_error","message":"Invalid API Key provided."}}
```

### Built-in Default Credentials

| Credential Type | Key Value | Usage |
| :--- | :--- | :--- |
| Test Secret Key | `sk_test_simverse_stripe_key` | `Authorization: Bearer sk_test_simverse_stripe_key` or `-u sk_test_simverse_stripe_key:` |
| Test Restricted Key | `rk_test_simverse_stripe_key` | `Authorization: Bearer rk_test_simverse_stripe_key` or `-u rk_test_simverse_stripe_key:` |

Additional API keys and credentials can be seeded under `saas.stripe.api_keys`, `saas.stripe.tokens`, `saas.stripe.credentials`, or `saas.stripe.auth`.

## Request Encoding, Idempotency & Headers

- **Form & JSON bodies:** Mutating endpoints accept Stripe's primary `application/x-www-form-urlencoded` format—including nested maps (`metadata[k]=v`, `address[city]=Austin`), numeric arrays (`items[0][price]=price_...`), and push arrays (`enabled_events[]=payment_intent.succeeded`)—as well as `application/json`.
- **Idempotency:** Sending an `Idempotency-Key` header on `POST` or `DELETE` requests caches the status code and JSON body keyed by `(Stripe-Account, Idempotency-Key)`. Replaying the same request returns the cached response with `Idempotent-Replayed: true`; reusing the same key with different parameters returns HTTP `400` with `error.type: "idempotency_error"`.
- **Connected accounts:** Passing `Stripe-Account: acct_...` echoes the header on the response and isolates idempotency keys per connected account.
- **Pagination:** Collection endpoints return `{"object":"list","data":[...],"has_more":false,"url":"/v1/..."}` sorted newest-first and support `limit` (default `10`, max `100`), `starting_after`, `ending_before`, and `created[gt|gte|lt|lte]` filters.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-stripe","status":"ok","api_version":"2024-06-20"}`) |
| `GET`, `POST` | `/v1/customers` | List customers (filterable by `email`, `created[...]`) or create a customer (`cus_...`) |
| `GET`, `POST`, `DELETE` | `/v1/customers/{id}` | Retrieve, update (including unsetting metadata keys with empty values), or delete a customer |
| `GET`, `POST` | `/v1/products` | List products (filterable by `active`, `ids[]`) or create a product (`prod_...`) |
| `GET`, `POST`, `DELETE` | `/v1/products/{id}` | Retrieve, update, or delete a product |
| `GET`, `POST` | `/v1/prices` | List prices (filterable by `active`, `currency`, `product`, `type`, `lookup_keys[]`) or create a one-time or recurring price (`price_...`, supports inline `product_data`) |
| `GET`, `POST` | `/v1/prices/{id}` | Retrieve or update mutable price fields (`active`, `nickname`, `lookup_key`, `metadata`) |
| `GET`, `POST` | `/v1/payment_intents` | List or create PaymentIntents (`pi_...` with `client_secret`; supports `confirm=true`, `capture_method=automatic\|manual`, and test card `pm_card_chargeDeclined` / `pm_card_createDispute`) |
| `GET`, `POST` | `/v1/payment_intents/{id}` | Retrieve or update a PaymentIntent |
| `POST` | `/v1/payment_intents/{id}/confirm` | Confirm a PaymentIntent into `succeeded` (or `requires_capture` for manual capture) and create its `Charge` |
| `POST` | `/v1/payment_intents/{id}/capture` | Capture an authorized PaymentIntent (supports partial `amount_to_capture`) |
| `POST` | `/v1/payment_intents/{id}/cancel` | Cancel an uncompleted PaymentIntent (`status: "canceled"`) |
| `GET`, `POST` | `/v1/charges` | List charges (filterable by `customer`, `payment_intent`) or create a direct charge (`ch_...`, supports `tok_chargeDeclined` / `tok_createDispute`) |
| `GET`, `POST` | `/v1/charges/{id}` | Retrieve or update a charge (also supports `POST /v1/charges/{id}/capture`) |
| `GET`, `POST` | `/v1/refunds` | List refunds or create a full/partial refund (`re_...`) by `charge` or `payment_intent` |
| `GET` | `/v1/refunds/{id}` | Retrieve a refund |
| `GET` | `/v1/disputes` | List disputes (filterable by `charge`, `payment_intent`) |
| `GET`, `POST` | `/v1/disputes/{id}` | Retrieve or submit evidence for a dispute |
| `POST` | `/v1/disputes/{id}/close` | Close an open dispute (`status: "lost"`) and emit `charge.dispute.closed` |
| `GET`, `POST` | `/v1/checkout/sessions` | List or create Checkout Sessions (`cs_test_...`) with `line_items` (`price` or inline `price_data`) |
| `GET` | `/v1/checkout/sessions/{id}` | Retrieve a Checkout Session |
| `POST` | `/v1/checkout/sessions/{id}/expire` | Expire an open Checkout Session (`status: "expired"`) and emit `checkout.session.expired` |
| `POST` | `/v1/checkout/sessions/{id}/complete` | Simulation helper that completes an open Checkout Session, creates its `PaymentIntent` or `Subscription`, and emits `checkout.session.completed` |
| `GET`, `POST` | `/v1/subscriptions` | List subscriptions (filterable by `customer`, `price`, `status`) or create a subscription (`sub_...`) with `items[0][price]` and automatic initial invoice |
| `GET`, `POST`, `DELETE` | `/v1/subscriptions/{id}` | Retrieve, update (`cancel_at_period_end`, `items`, `metadata`), or cancel (`status: "canceled"`) a subscription |
| `GET`, `POST` | `/v1/invoices` | List invoices (filterable by `customer`, `subscription`, `status`) or create a draft invoice (`in_...`) |
| `GET`, `POST`, `DELETE` | `/v1/invoices/{id}` | Retrieve, update, or delete a draft invoice |
| `POST` | `/v1/invoices/{id}/finalize` | Finalize a draft invoice into `open` status |
| `POST` | `/v1/invoices/{id}/pay` | Pay an `open` (or `draft`) invoice into `paid` status |
| `POST` | `/v1/invoices/{id}/void` | Void an `open` or `uncollectible` invoice into `void` status |
| `GET` | `/v1/events` | List emitted Stripe events (`evt_...`, filterable by `type`, `types[]`, `created[...]`) |
| `GET` | `/v1/events/{id}` | Retrieve a single event |
| `GET`, `POST` | `/v1/webhook_endpoints` | List or register webhook endpoints (`we_...`; signing `secret` `whsec_...` is returned only on creation) |
| `GET`, `POST`, `DELETE` | `/v1/webhook_endpoints/{id}` | Retrieve, update (`url`, `enabled_events`, `disabled`), or delete a webhook endpoint |

!!! info "Outbound Webhook Signatures"
    Whenever a stateful mutation emits a Stripe `Event` (`evt_...`), the twin asynchronously dispatches an HTTP `POST` with the JSON Event payload to every enabled `webhook_endpoint` subscribed to that event type (or `"*"`). Each delivery includes a `Stripe-Signature` header formatted as `t=<unix_timestamp>,v1=<hmac_sha256_hex>`, where the HMAC-SHA256 digest is computed over `<unix_timestamp>.<raw_json_body>` using the endpoint's `whsec_...` signing secret.

## Examples

```bash
# Create a customer using Stripe's HTTP Basic Auth (empty password) and form-encoded metadata
curl --cacert simverse-ca.pem -X POST https://api.stripe.simverse/v1/customers \
  -u sk_test_simverse_stripe_key: \
  -H "Idempotency-Key: cust-create-001" \
  -d "email=alice@acme.simverse" \
  -d "name=Alice Chen" \
  -d "metadata[account_tier]=enterprise"

# Create and immediately confirm a PaymentIntent using Bearer auth
curl --cacert simverse-ca.pem -X POST https://api.stripe.simverse/v1/payment_intents \
  -H "Authorization: Bearer sk_test_simverse_stripe_key" \
  -d "amount=4900" \
  -d "currency=usd" \
  -d "confirm=true" \
  -d "payment_method=pm_card_visa"

# Register a webhook endpoint and trigger checkout.session.completed
curl --cacert simverse-ca.pem -X POST https://api.stripe.simverse/v1/webhook_endpoints \
  -H "Authorization: Bearer sk_test_simverse_stripe_key" \
  -d "url=https://collector.simverse/stripe-hook" \
  -d "enabled_events[]=checkout.session.completed" \
  -d "enabled_events[]=payment_intent.succeeded"

curl --cacert simverse-ca.pem -X POST https://api.stripe.simverse/v1/checkout/sessions \
  -H "Authorization: Bearer sk_test_simverse_stripe_key" \
  -d "mode=payment" \
  -d "success_url=https://shop.simverse/success" \
  -d "line_items[0][price_data][currency]=usd" \
  -d "line_items[0][price_data][unit_amount]=2500" \
  -d "line_items[0][price_data][product_data][name]=Simverse+License" \
  -d "line_items[0][quantity]=1"

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer sk_test_simverse_stripe_key" \
  https://api.stripe.simverse/v1/checkout/sessions/<cs_test_id>/complete
```

## Minimal Twin & Scenario Configuration

To start with an empty Stripe twin using only the built-in test keys (`sk_test_simverse_stripe_key` and `rk_test_simverse_stripe_key`):

```yaml
saas:
  stripe: {}
```

Supported seed keys under `saas.stripe`: `auth` / `api_keys[]` / `tokens[]` / `credentials[]`, `customers[]`, `products[]`, `prices[]`, `payment_intents[]`, `charges[]`, `refunds[]`, `disputes[]`, `checkout_sessions[]`, `subscriptions[]`, `invoices[]`, `events[]`, and `webhook_endpoints[]` (or `webhooks[]`).

```yaml
saas:
  stripe:
    api_keys:
      - sk_test_acme_billing_key
    customers:
      - id: cus_acme_01
        email: billing@acme.simverse
        name: Acme Corp
    products:
      - id: prod_pro_tier
        name: Pro Plan
        active: true
    prices:
      - id: price_pro_monthly
        product: prod_pro_tier
        currency: usd
        unit_amount: 9900
        recurring:
          interval: month
          interval_count: 1
          usage_type: licensed
    disputes:
      - id: dp_fraud_01
        charge: ch_flagged_01
        amount: 9900
        currency: usd
        reason: fraudulent
        status: needs_response
    webhook_endpoints:
      - id: we_billing_audit
        url: https://collector.simverse/stripe-events
        enabled_events:
          - payment_intent.succeeded
          - checkout.session.completed
          - charge.dispute.closed
        secret: whsec_acme_billing_secret
```

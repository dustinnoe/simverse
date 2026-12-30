# Xero SaaS Twin

<span class="sv-pill">Hostnames: `xero.simverse`, `api.xero.simverse`, `identity.xero.simverse`</span>

The Xero SaaS twin emulates Xero's OAuth 2.0 Identity server (`identity.xero.simverse`), Connections API (`api.xero.simverse/connections`), and Accounting API 2.0 (`api.xero.simverse/api.xro/2.0/*`)—including multi-tenant `Xero-Tenant-Id` isolation, contact management, invoice lifecycle state enforcement, payment settlement and reversal, chart of accounts, items, bank transactions, read-only general ledger journals, and base64 HMAC-SHA256 signed outbound webhooks.

## Authentication

Xero separates identity authentication from tenant authorisation:

1. **OAuth 2.0 Bearer Token (required on `/connections` and `/api.xro/2.0/*`):**
   ```text
   Authorization: Bearer <oauth_access_token>
   ```
   Missing headers, unsupported schemes (such as `Basic` or `Token`), or unknown, expired, and revoked tokens return HTTP `401 Unauthorized` with Xero's Problem Details envelope:
   ```json
   {"Type":null,"Title":"Unauthorized","Status":401,"Detail":"Access token is invalid, expired, or revoked"}
   ```

2. **Tenant Header (required on all `/api.xro/2.0/*` Accounting API routes):**
   ```text
   Xero-Tenant-Id: <tenant_uuid>
   ```
   Missing, unknown, or disconnected tenant IDs return HTTP `403 Forbidden`:
   ```json
   {"Type":null,"Title":"Forbidden","Status":403,"Detail":"Xero-Tenant-Id header is required"}
   ```

### OAuth 2.0 Token & Revocation Endpoints

- `POST https://identity.xero.simverse/connect/token` (also served on `xero.simverse`) supports `authorization_code`, `refresh_token`, and `client_credentials` grants using HTTP Basic Auth (`Authorization: Basic base64(client_id:client_secret)`) or form/JSON `client_id` and `client_secret` fields.
- `POST https://identity.xero.simverse/connect/revocation` revokes an access or refresh token (`token=...`) and returns HTTP `200 OK` with an empty body per RFC 7009.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Bearer Access Token | `eyJhbGci.simverse_xero_token` | `Authorization: Bearer eyJhbGci.simverse_xero_token` |
| Default Tenant ID | `simverse-tenant-001` | `Xero-Tenant-Id: simverse-tenant-001` (`Acme Corp`) |
| OAuth 2.0 Client ID | `simverse-xero-client` | HTTP Basic username or `client_id` on `POST /connect/token` |
| OAuth 2.0 Client Secret | `simverse-xero-secret` | HTTP Basic password or `client_secret` on `POST /connect/token` |

Additional credentials can be seeded under `saas.xero.tokens`, `saas.xero.oauth_clients`, `saas.xero.credentials`, or `saas.xero.auth`.

## Supported Endpoints

### OAuth 2.0 & Tenant Connections

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/connect/token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for Bearer access and refresh tokens |
| `POST` | `/connect/revocation` | Revoke an access or refresh token so subsequent API calls return `401` |
| `GET` | `/connections` | List connected Xero organisations (`id`, `tenantId`, `tenantType`, `tenantName`); supports `?authEventId=` |
| `DELETE` | `/connections/{id}` | Disconnect a tenant (`204 No Content`); subsequent Accounting API calls for that tenant return `403` |

### Accounting API 2.0 (`/api.xro/2.0/*`)

All Accounting API endpoints accept both Xero collection envelopes (for example, `{"Invoices":[...]}`) and single-object JSON payloads on `POST` and `PUT`, and return Xero's standard response envelope (`Id`, `Status`, `ProviderName`, `DateTimeUTC`, and resource array).

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/api.xro/2.0/Organisation` | Inspect organisation profile for the active `Xero-Tenant-Id` |
| `GET`, `POST`, `PUT` | `/api.xro/2.0/Contacts` | List (`?where=`, `?IDs=`, `?searchTerm=`, `?includeArchived=true`, `?order=`, `?page=`), upsert (`POST`), or create (`PUT`) contacts |
| `GET`, `POST` | `/api.xro/2.0/Contacts/{ContactID}` | Fetch or update a single contact |
| `GET`, `POST`, `PUT` | `/api.xro/2.0/Invoices` | List (`?where=`, `?Statuses=`, `?ContactIDs=`, `?InvoiceNumbers=`, `?IDs=`, `?order=`, `?page=`), upsert (`POST`), or create (`PUT`) invoices with line-item totals and lifecycle enforcement |
| `GET`, `POST` | `/api.xro/2.0/Invoices/{InvoiceID}` | Fetch (by `InvoiceID` or `InvoiceNumber`) or update an invoice |
| `GET`, `POST`, `PUT` | `/api.xro/2.0/Payments` | List (`?where=`, `?order=`, `?page=`) or record payments against `AUTHORISED` invoices, updating `AmountPaid`/`AmountDue` and transitioning settled invoices to `PAID` |
| `GET`, `POST` | `/api.xro/2.0/Payments/{PaymentID}` | Inspect a payment or reverse it (`{"Status":"DELETED"}`), restoring invoice `AmountDue` and reverting `PAID` to `AUTHORISED` |
| `GET`, `POST`, `PUT` | `/api.xro/2.0/Accounts` | List (`?where=`, `?order=`), upsert, or create Chart of Accounts entries (pre-populated with default accounts `090`, `200`, `400`, `610`, `800`) |
| `GET`, `POST`, `DELETE` | `/api.xro/2.0/Accounts/{AccountID}` | Fetch, update, or delete an account by ID or code |
| `GET`, `POST`, `PUT` | `/api.xro/2.0/Items` | List (`?where=`, `?order=`), upsert, or create inventory and service items |
| `GET`, `POST`, `DELETE` | `/api.xro/2.0/Items/{ItemID}` | Fetch, update, or delete an item by ID or code |
| `GET`, `POST`, `PUT` | `/api.xro/2.0/BankTransactions` | List (`?where=`, `?order=`, `?page=`), upsert, or create `SPEND` and `RECEIVE` bank transactions |
| `GET`, `POST` | `/api.xro/2.0/BankTransactions/{BankTransactionID}` | Fetch or update a bank transaction |
| `GET` | `/api.xro/2.0/Journals` | List read-only general ledger journals (supports `?offset=` and `?paymentsOnly=true`), automatically appended when invoices are authorised, payments are recorded, or bank transactions are posted |
| `GET` | `/api.xro/2.0/Journals/{JournalID}` | Fetch a single journal by `JournalID` or `JournalNumber` |

!!! info "Invoice Lifecycle & Outbound Webhooks"
    - **Invoice Status Transitions:** Invoices follow Xero's strict lifecycle (`DRAFT` -> `SUBMITTED` -> `AUTHORISED` -> `PAID` via Payments, or `VOIDED` when unpaid; `DRAFT`/`SUBMITTED` may also transition to `DELETED`). Invalid jumps (such as setting `DRAFT` directly to `PAID`, voiding an invoice with payments applied, or editing a `PAID`/`VOIDED` invoice) return HTTP `400` with Xero's `ValidationException` envelope.
    - **Webhook Signatures:** Seeded webhooks under `saas.xero.webhooks` receive asynchronous `POST` notifications for `INVOICE` and `CONTACT` `CREATE`/`UPDATE` events signed with `x-xero-signature` containing the base64-encoded HMAC-SHA256 digest of the raw UTF-8 JSON body computed with the webhook `key`.

## Examples

```bash
# Discover connected tenants
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer eyJhbGci.simverse_xero_token" \
  https://api.xero.simverse/connections

# Exchange an OAuth 2.0 authorization code for a fresh Bearer token
curl --cacert simverse-ca.pem -X POST \
  -u "simverse-xero-client:simverse-xero-secret" \
  -d "grant_type=authorization_code&code=sim_auth_code_01" \
  https://identity.xero.simverse/connect/token

# Inspect the connected Organisation
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer eyJhbGci.simverse_xero_token" \
  -H "Xero-Tenant-Id: simverse-tenant-001" \
  https://api.xero.simverse/api.xro/2.0/Organisation

# Create and authorise a sales invoice
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJhbGci.simverse_xero_token" \
  -H "Xero-Tenant-Id: simverse-tenant-001" \
  -H "Content-Type: application/json" \
  -d '{
    "Invoices": [{
      "Type": "ACCREC",
      "Status": "AUTHORISED",
      "Contact": {"Name": "Globex Corporation"},
      "LineItems": [{
        "Description": "Managed Security Retainer",
        "Quantity": 1,
        "UnitAmount": 2500.00,
        "AccountCode": "200"
      }]
    }]
  }' \
  https://api.xero.simverse/api.xro/2.0/Invoices

# Filter authorised invoices using Xero's where clause
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer eyJhbGci.simverse_xero_token" \
  -H "Xero-Tenant-Id: simverse-tenant-001" \
  --data-urlencode 'where=Status=="AUTHORISED"' \
  https://api.xero.simverse/api.xro/2.0/Invoices

# Record a full payment to settle the invoice and transition it to PAID
curl --cacert simverse-ca.pem -X PUT \
  -H "Authorization: Bearer eyJhbGci.simverse_xero_token" \
  -H "Xero-Tenant-Id: simverse-tenant-001" \
  -H "Content-Type: application/json" \
  -d '{
    "Invoice": {"InvoiceNumber": "INV-0001"},
    "Account": {"Code": "090"},
    "Amount": 2500.00,
    "Reference": "ACH-2026-001"
  }' \
  https://api.xero.simverse/api.xro/2.0/Payments
```

## Minimal Twin & Scenario Configuration

To start with the default `Acme Corp` tenant (`simverse-tenant-001`), built-in chart of accounts, and default OAuth credentials:

```yaml
saas:
  xero: {}
```

Supported seed keys under `saas.xero`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `connections[]`, `organisation` / `organisations[]`, `contacts[]`, `invoices[]`, `payments[]`, `accounts[]`, `items[]`, `bank_transactions[]`, `journals[]`, and `webhooks[]` (`id`, `url`, `key` / `webhook_key` / `secret`, `events[]`, `tenant_id`, `active`).

```yaml
saas:
  xero:
    auth:
      tokens:
        - id: tok-ap-bot
          owner: ap-automation@acme.simverse
          token: eyJhbGci.ap_automation_token
    organisations:
      - OrganisationID: simverse-tenant-001
        Name: Acme Corp
        BaseCurrency: USD
    contacts:
      - ContactID: contact-globex-01
        Name: Globex Corporation
        EmailAddress: billing@globex.simverse
        IsCustomer: true
    invoices:
      - InvoiceID: inv-2026-1001
        InvoiceNumber: INV-1001
        Type: ACCREC
        Status: AUTHORISED
        Contact:
          ContactID: contact-globex-01
          Name: Globex Corporation
        LineItems:
          - Description: Q4 Incident Response Retainer
            Quantity: 1
            UnitAmount: 4500.00
            AccountCode: "200"
    webhooks:
      - id: wh-erp-sync
        url: https://collector.simverse/xero-events
        key: xero_webhook_signing_key
        events: [INVOICE, CONTACT]
```

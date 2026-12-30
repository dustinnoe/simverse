# DocuSign SaaS Twin

<span class="sv-pill">Hostnames: `docusign.simverse`, `account.docusign.simverse`, `demo.docusign.simverse`</span>

The DocuSign SaaS twin emulates the DocuSign eSignature REST API v2.1 (`https://demo.docusign.simverse/restapi/v2.1/...`) and OAuth 2.0 identity endpoints (`https://account.docusign.simverse/oauth/...`)—supporting OAuth 2.0 grants including JWT Grant, account discovery via `/oauth/userinfo`, stateful envelope workflows, multi-signer auto-completion, document retrieval, embedded signing URLs, reusable templates, and HMAC-SHA256 signed DocuSign Connect webhooks.

## Authentication

All `/restapi/v2.1/*` endpoints and `GET /oauth/userinfo` require an `Authorization: Bearer <access_token>` header carrying either a configured Bearer token or an OAuth 2.0 access token minted via `POST /oauth/token`.

Requests with missing headers, unsupported schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with DocuSign's exact error payload:

```json
{"errorCode":"USER_AUTHENTICATION_FAILED","message":"One or both of Username and Password are invalid."}
```

The OAuth 2.0 endpoints on `account.docusign.simverse` (also reachable via `docusign.simverse` and `demo.docusign.simverse`) implement:

- `POST /oauth/token` — Supports `authorization_code`, `refresh_token`, `client_credentials`, and DocuSign JWT Grant (`urn:ietf:params:oauth:grant-type:jwt-bearer`). Client credentials can be supplied via HTTP Basic authentication (`Authorization: Basic <base64(client_id:client_secret)>`) or form/JSON body parameters (`client_id`, `client_secret`).
- `POST /oauth/revoke` — Revokes an access token, refresh token, or Bearer token so subsequent protected API requests fail immediately with `401 USER_AUTHENTICATION_FAILED`.
- `GET /oauth/userinfo` — Authenticated with `Authorization: Bearer <access_token>`. Returns the caller's user profile and associated DocuSign accounts, including the default account `simverse-account-01` with `base_uri: "https://demo.docusign.simverse"`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Bearer Access Token | `eyJ0eXAi.simverse_docusign_token` | `Authorization: Bearer eyJ0eXAi.simverse_docusign_token` |
| OAuth 2.0 Integration Key (`client_id`) | `simverse-docusign-client` | `POST /oauth/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Secret Key (`client_secret`) | `simverse-docusign-secret` | `POST /oauth/token` (`client_secret` or HTTP Basic password) |

Additional Bearer tokens, OAuth clients, and credentials can be seeded under `saas.docusign.tokens`, `saas.docusign.oauth_clients`, or `saas.docusign.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-docusign","status":"ok","api_version":"v2.1"}`) |
| `POST` | `/oauth/token` | Mint OAuth 2.0 tokens (`authorization_code`, `refresh_token`, `client_credentials`, `urn:ietf:params:oauth:grant-type:jwt-bearer`) |
| `POST` | `/oauth/revoke` | Revoke an access token, refresh token, or Bearer token |
| `GET` | `/oauth/userinfo` | Return authenticated user profile and DocuSign accounts (`simverse-account-01` by default) |
| `POST` | `/restapi/v2.1/accounts/{accountId}/envelopes` | Create a draft (`created`) or immediately dispatched (`sent`) envelope from inline `documents` or a `templateId` + `templateRoles` / `recipients` |
| `GET` | `/restapi/v2.1/accounts/{accountId}/envelopes` | List envelopes with `?status=`, `?from_date=`, `?to_date=`, `?search_text=`, `?envelope_ids=`, `?count=`, and `?start_position=` |
| `GET` | `/restapi/v2.1/accounts/{accountId}/envelopes/{envelopeId}` | Retrieve full envelope metadata, documents list, and recipients |
| `PUT` | `/restapi/v2.1/accounts/{accountId}/envelopes/{envelopeId}` | Send a draft (`sent`), void with `voidedReason` (`voided`), or transition to `delivered`, `completed`, or `declined`—firing matching Connect webhooks |
| `GET`, `PUT` | `/restapi/v2.1/accounts/{accountId}/envelopes/{envelopeId}/recipients` | Inspect or update recipients; setting all signers to `completed` automatically completes the envelope and fires `envelope-completed` |
| `GET` | `/restapi/v2.1/accounts/{accountId}/envelopes/{envelopeId}/documents` | List document metadata attached to an envelope |
| `GET` | `/restapi/v2.1/accounts/{accountId}/envelopes/{envelopeId}/documents/{docId}` | Download decoded document bytes by `docId`, or request virtual `combined` or `certificate` documents |
| `POST` | `/restapi/v2.1/accounts/{accountId}/envelopes/{envelopeId}/views/recipient` | Generate a simulated embedded signing URL (`https://demo.docusign.simverse/Signing/MTRedeem/v1/...`) |
| `GET`, `POST` | `/restapi/v2.1/accounts/{accountId}/templates` | List (supports `?search_text=`) or create reusable envelope templates |
| `GET`, `DELETE` | `/restapi/v2.1/accounts/{accountId}/templates/{templateId}` | Retrieve or delete a template |
| `GET`, `POST` | `/restapi/v2.1/accounts/{accountId}/connect` | List or register DocuSign Connect webhook configurations |
| `GET`, `DELETE` | `/restapi/v2.1/accounts/{accountId}/connect/{connectId}` | Inspect or delete a DocuSign Connect webhook configuration |

!!! info "DocuSign Connect HMAC Signatures"
    When envelope or recipient events occur (`envelope-sent`, `envelope-delivered`, `envelope-completed`, `envelope-declined`, `envelope-voided`, `recipient-sent`, `recipient-delivered`, `recipient-completed`, `recipient-declined`), the twin sends asynchronous Connect 2.0 JSON (SIM) `POST` requests to matching active Connect listeners with the `X-DocuSign-Signature-1` header containing the standard base64-encoded HMAC-SHA256 digest of the raw JSON body signed with the configuration's `hmacSecret`.

## Examples

```bash
# Discover the active account and base_uri with the built-in Bearer token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer eyJ0eXAi.simverse_docusign_token" \
  https://account.docusign.simverse/oauth/userinfo

# Exchange a JWT Grant assertion for an OAuth 2.0 access token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" \
  -d "assertion=eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJzaW12ZXJzZSJ9.sig" \
  https://account.docusign.simverse/oauth/token

# Register a DocuSign Connect webhook listener
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJ0eXAi.simverse_docusign_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Contract Events","urlToPublishTo":"https://collector.simverse/docusign","events":["envelope-sent","envelope-completed","envelope-voided"],"hmacSecret":"whsec_docusign_demo"}' \
  https://demo.docusign.simverse/restapi/v2.1/accounts/simverse-account-01/connect

# Send an envelope with a base64-encoded document and a signer
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJ0eXAi.simverse_docusign_token" \
  -H "Content-Type: application/json" \
  -d '{
    "emailSubject": "Please sign Vendor NDA",
    "status": "sent",
    "documents": [{"documentId":"1","name":"NDA.txt","fileExtension":"txt","documentBase64":"Tm9uLURpc2Nsb3N1cmUgQWdyZWVtZW50"}],
    "recipients": {"signers":[{"recipientId":"1","name":"Alice Legal","email":"alice@acme.simverse","routingOrder":"1"}]}
  }' \
  https://demo.docusign.simverse/restapi/v2.1/accounts/simverse-account-01/envelopes

# Mark the signer completed (automatically completes the envelope and fires envelope-completed)
curl --cacert simverse-ca.pem -X PUT \
  -H "Authorization: Bearer eyJ0eXAi.simverse_docusign_token" \
  -H "Content-Type: application/json" \
  -d '{"signers":[{"recipientId":"1","status":"completed"}]}' \
  https://demo.docusign.simverse/restapi/v2.1/accounts/simverse-account-01/envelopes/<envelopeId>/recipients

# Generate an embedded signing URL for a sent envelope
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJ0eXAi.simverse_docusign_token" \
  -H "Content-Type: application/json" \
  -d '{"returnUrl":"https://app.acme.simverse/callback","authenticationMethod":"none","email":"alice@acme.simverse","userName":"Alice Legal"}' \
  https://demo.docusign.simverse/restapi/v2.1/accounts/simverse-account-01/envelopes/<envelopeId>/views/recipient
```

## Minimal Twin & Scenario Configuration

To start with an empty DocuSign twin using only the default account (`simverse-account-01`) and built-in credentials:

```yaml
saas:
  docusign: {}
```

Supported seed keys under `saas.docusign`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `accounts[]`, `templates[]`, `envelopes[]`, and `connect[]` (or `connect_configurations[]` / `webhooks[]`).

```yaml
saas:
  docusign:
    tokens:
      - id: tok-legal-ops
        owner: Legal Automation
        email: legal@acme.simverse
        token: eyJ0eXAi.legal_ops_docusign_token
    accounts:
      - account_id: simverse-account-01
        account_name: Acme Legal Production
        is_default: true
    templates:
      - template_id: tpl-mutual-nda
        account_id: simverse-account-01
        name: Mutual NDA v3
        email_subject: Please sign Acme Mutual NDA
        documents:
          - document_id: "1"
            name: Mutual-NDA-v3.txt
            content: "Acme Corp Mutual Non-Disclosure Agreement"
        recipients:
          signers:
            - recipientId: "1"
              roleName: Counterparty
              routingOrder: "1"
    envelopes:
      - envelope_id: env-msa-2026
        account_id: simverse-account-01
        status: sent
        email_subject: Acme MSA Renewal 2026
        documents:
          - document_id: "1"
            name: MSA-2026.txt
            content: "Master Services Agreement 2026"
        recipients:
          signers:
            - recipientId: "1"
              name: Dana Counsel
              email: dana@partner.example
              routingOrder: "1"
    connect:
      - connect_id: conn-legal-siem
        account_id: simverse-account-01
        name: Legal Audit Stream
        url: https://collector.simverse/docusign
        events: [envelope-sent, envelope-completed, envelope-voided]
        hmac_secret: whsec_acme_docusign_connect
```

# Typeform SaaS Twin

<span class="sv-pill">Hostnames: `typeform.simverse`, `api.typeform.simverse`</span>

The Typeform SaaS twin emulates Typeform's **Create API**, **Responses API**, **Webhooks API**, and **OAuth 2.0** server—supporting Personal Tokens (`tfp_...`), OAuth 2.0 access tokens, workspace management, full form CRUD and JSON Patch updates, response ingestion with filtering and pagination, and real outbound HMAC-SHA256 signed webhook deliveries.

## Authentication

All protected Typeform API endpoints require an `Authorization: Bearer <token>` header carrying either a Typeform Personal Token (`tfp_...`) or an OAuth 2.0 access token minted from `POST /oauth/token`.

Requests with missing headers, unsupported schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Typeform's exact error envelope:

```json
{"code":"AUTHENTICATION_FAILED","description":"Authentication failed"}
```

The OAuth 2.0 endpoints on `api.typeform.simverse` (and `typeform.simverse`) implement:

- `POST /oauth/token` — Supports `authorization_code`, `refresh_token`, and `client_credentials` grants using form-encoded or JSON parameters (`client_id`, `client_secret`) or HTTP Basic authentication. Returns `access_token`, `refresh_token`, `token_type` (`Bearer`), `expires_in` (`3600`), and `scope`.
- `POST /oauth/revoke` — Revokes an OAuth access token, refresh token, or personal token (`token`, with optional `client_id` / `client_secret` validation) so subsequent API calls fail immediately with `401 AUTHENTICATION_FAILED`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Personal Token | `tfp_simverse_typeform_token` | `Authorization: Bearer tfp_simverse_typeform_token` |
| OAuth 2.0 Client ID | `simverse-typeform-client` | `POST /oauth/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-typeform-secret` | `POST /oauth/token` (`client_secret` or HTTP Basic password) |

Additional personal tokens, OAuth clients, and credentials can be seeded under `saas.typeform.tokens`, `saas.typeform.oauth_clients`, `saas.typeform.credentials`, or `saas.typeform.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-typeform","status":"ok"}`) |
| `POST` | `/oauth/token` | Mint OAuth 2.0 access and refresh tokens (`authorization_code`, `refresh_token`, `client_credentials`) |
| `POST` | `/oauth/revoke` | Revoke an OAuth token or personal token |
| `GET` | `/me` | Return the authenticated Typeform account (`user_id`, `alias`, `email`, `language`) |
| `GET`, `POST` | `/workspaces` | List workspaces (supports `?search=`, `?page=`, `?page_size=`) or create a workspace |
| `GET`, `PATCH`, `DELETE` | `/workspaces/{workspace_id}` | Inspect, JSON Patch (`204`), or delete (`204`) a workspace |
| `GET`, `POST` | `/forms` | List forms (`?search=`, `?workspace_id=`, `?page=`, `?page_size=`, `?sort_by=`, `?order_by=`) or create a form (`title`, `fields`, `hidden`, `theme`, `settings`) |
| `GET`, `PUT`, `PATCH`, `DELETE` | `/forms/{form_id}` | Retrieve, replace (`200`), apply RFC 6902 JSON Patch (`204`), or delete (`204`) a form |
| `GET` | `/forms/{form_id}/responses` | List responses with `total_items`, `page_count`, and `items` (filterable by `page_size`, `since`, `until`, `completed`, `query`, `after`, `before`, `fields`, `included_response_ids`, `excluded_response_ids`, `sort`) |
| `POST` | `/forms/{form_id}/responses` | Simulation submission endpoint that records a response (`token`, `submitted_at`, `answers`, `hidden`) and triggers matching enabled webhooks |
| `DELETE` | `/forms/{form_id}/responses` | Delete specific responses via `?included_response_ids=tok1,tok2` (`204`) |
| `GET` | `/forms/{form_id}/webhooks` | List webhooks configured for a form |
| `GET`, `PUT`, `DELETE` | `/forms/{form_id}/webhooks/{tag}` | Inspect, create/update (`url`, `enabled`, `secret`, `verify_ssl`), or delete (`204`) a form webhook by tag |

!!! info "Outbound Webhook Signatures"
    When a completed response is submitted to `POST /forms/{form_id}/responses`, the twin dispatches asynchronous HTTP `POST` requests carrying a `form_response` event payload to every enabled webhook on that form. When a webhook has a `secret` configured, the request includes a `Typeform-Signature` header formatted as `sha256=<base64_hmac_sha256>`, computed as standard Base64-encoded HMAC-SHA256 over the raw JSON request body.

## Examples

```bash
# Inspect the authenticated Typeform account using the built-in Personal Token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer tfp_simverse_typeform_token" \
  https://api.typeform.simverse/me

# Exchange an OAuth 2.0 authorization code for an access token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=authorization_code" \
  -d "client_id=simverse-typeform-client" \
  -d "client_secret=simverse-typeform-secret" \
  -d "code=tf_auth_code_42" \
  https://api.typeform.simverse/oauth/token

# Create a form with fields and hidden parameters
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer tfp_simverse_typeform_token" \
  -H "Content-Type: application/json" \
  -d '{"title":"Security Intake","hidden":["utm_source"],"fields":[{"id":"f_email","ref":"reporter_email","title":"Work Email","type":"email"},{"id":"f_desc","ref":"summary","title":"Incident Summary","type":"long_text"}]}' \
  https://api.typeform.simverse/forms

# Register a signed webhook on the form
curl --cacert simverse-ca.pem -X PUT \
  -H "Authorization: Bearer tfp_simverse_typeform_token" \
  -H "Content-Type: application/json" \
  -d '{"url":"https://collector.simverse/typeform","enabled":true,"secret":"whsec_demo_secret","verify_ssl":true}' \
  https://api.typeform.simverse/forms/<form_id>/webhooks/siem-intake

# Simulate a response submission (records response and dispatches signed form_response webhook)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer tfp_simverse_typeform_token" \
  -H "Content-Type: application/json" \
  -d '{"hidden":{"utm_source":"intranet"},"answers":[{"field":{"id":"f_email"},"type":"email","email":"alice@acme.simverse"},{"field":{"id":"f_desc"},"type":"text","text":"Suspicious login alert"}]}' \
  https://api.typeform.simverse/forms/<form_id>/responses

# Query completed responses matching a keyword
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer tfp_simverse_typeform_token" \
  --data-urlencode "completed=true" \
  --data-urlencode "query=suspicious" \
  --data-urlencode "page_size=25" \
  https://api.typeform.simverse/forms/<form_id>/responses
```

## Minimal Twin & Scenario Configuration

To start with an empty Typeform twin using only the default account (`01SIMVERSEUSER000000000001`), default workspace (`ws_default`), and built-in credentials:

```yaml
saas:
  typeform: {}
```

Supported seed keys under `saas.typeform`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `workspaces[]`, `forms[]` (with optional nested `responses[]` and `webhooks[]`), `responses[]`, and `webhooks[]`.

```yaml
saas:
  typeform:
    tokens:
      - id: tok-secops
        owner: usr-secops-01
        email: secops@acme.simverse
        token: tfp_acme_secops_token
    users:
      - user_id: usr-secops-01
        alias: SecOps Bot
        email: secops@acme.simverse
        language: en
    workspaces:
      - id: ws_secops
        name: SecOps Intake
        shared: true
    forms:
      - id: tf_phish_intake
        title: Phishing Report Intake
        workspace_id: ws_secops
        hidden: [department]
        fields:
          - id: f_subject
            ref: email_subject
            title: Suspicious Email Subject
            type: short_text
        responses:
          - token: resp_seed_01
            submitted_at: "2026-12-29T14:00:00Z"
            hidden:
              department: finance
            answers:
              - field:
                  id: f_subject
                type: text
                text: "Urgent Invoice Approval Required"
        webhooks:
          - tag: soc-webhook
            url: https://collector.simverse/typeform
            enabled: true
            verify_ssl: true
            secret: whsec_acme_typeform
```

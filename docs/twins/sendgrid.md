# SendGrid SaaS Twin

<span class="sv-pill">Hostnames: `sendgrid.simverse`, `api.sendgrid.simverse`</span>

The SendGrid SaaS twin emulates SendGrid's Web API v3 transactional email platform—covering mail dispatch with suppression list enforcement, an inspectable email activity outbox, dynamic transactional templates and versions, bounce and block suppression lists, stateful API key minting and revocation, and real outbound Event Webhook batch delivery.

## Authentication

All API endpoints under `/v3/*` enforce SendGrid's documented **Bearer API Key** authentication header:

```http
Authorization: Bearer <SG.api_key>
```

Missing headers, non-Bearer schemes (such as HTTP Basic or `Token`), unknown keys, expired keys, and revoked keys are rejected with HTTP `401 Unauthorized` and SendGrid's exact error envelope:

```json
{"errors":[{"message":"The provided authorization grant is invalid, expired, or revoked","field":null,"help":null}]}
```

### Built-in Default Credentials

| Credential Type | API Key ID | API Key (`Authorization: Bearer ...`) |
| :--- | :--- | :--- |
| Default API Key | `simverse_sendgrid_key` | `SG.simverse_sendgrid_key.simverse_secret` |

Additional API keys can be minted at runtime via `POST /v3/api_keys` (which persists `SG.<id>.<secret>` credentials directly into Simverse's `AuthStore`) or pre-seeded under `saas.sendgrid.api_keys`, `saas.sendgrid.tokens`, `saas.sendgrid.credentials`, or `saas.sendgrid.auth`. Deleting a key via `DELETE /v3/api_keys/{api_key_id}` revokes it immediately.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated health check (`{"service":"simverse-sendgrid","status":"ok","api_version":"v3"}`) |
| `POST` | `/v3/mail/send` | Validate `personalizations[].to`, `from`, `subject`/`template_id`, and `content`; drop suppressed recipients on bounce/block lists; persist outbox messages; return `202 Accepted` with `X-Message-Id`; dispatch Event Webhook batch |
| `GET` | `/v3/messages` | List persisted outbox messages (filterable via `?query=`, `?to_email=`, `?from_email=`, `?subject=`, `?status=`, and `?limit=`) |
| `GET` | `/v3/messages/{msg_id}` | Retrieve a single outbox message with its content, metadata, and delivery event history |
| `GET`, `POST` | `/v3/templates` | List templates (supports `?generations=dynamic\|legacy` and `?page_size=`) or create a new dynamic/legacy template (`d-...`) |
| `GET`, `PATCH`, `DELETE` | `/v3/templates/{id}` | Retrieve, rename, or delete (`204`) a transactional template |
| `POST` | `/v3/templates/{id}/versions` | Create a template version (setting `active: 1` automatically deactivates prior versions on the template) |
| `GET`, `PATCH`, `DELETE` | `/v3/templates/{id}/versions/{version_id}` | Inspect, update, or delete a specific template version |
| `GET`, `POST`, `DELETE` | `/v3/suppression/bounces` | List, add, or bulk-delete bounce suppression records |
| `GET`, `DELETE` | `/v3/suppression/bounces/{email}` | Inspect or remove (`204`) a specific email address from the bounce suppression list |
| `GET`, `POST`, `DELETE` | `/v3/suppression/blocks` | List, add, or bulk-delete block suppression records |
| `GET`, `DELETE` | `/v3/suppression/blocks/{email}` | Inspect or remove (`204`) a specific email address from the block suppression list |
| `GET`, `POST` | `/v3/api_keys` | List active API keys (without exposing secrets) or mint a new `SG.<id>.<secret>` key persisted in `AuthStore` |
| `GET`, `PATCH`, `PUT`, `DELETE` | `/v3/api_keys/{api_key_id}` | Inspect, update name/scopes, or immediately revoke (`204`) an API key |
| `GET`, `PATCH`, `PUT` | `/v3/user/webhooks/event/settings` | Retrieve or update Event Webhook URL, enabled flag, event toggles (`processed`, `delivered`, `dropped`, `bounce`, etc.), and signing settings |

!!! info "Outbound Event Webhook Delivery & Signatures"
    When Event Webhooks are enabled (`enabled: true` with a non-empty `url`), every non-sandbox `POST /v3/mail/send` asynchronously POSTs a JSON array of SendGrid event objects (`[{"event":"processed",...},{"event":"delivered",...}]` or `[{"event":"dropped",...}]` for suppressed recipients). When `signed` is `true` (the default), requests include `X-Twilio-Email-Event-Webhook-Timestamp` and `X-Twilio-Email-Event-Webhook-Signature` computed as Base64 HMAC-SHA256 over `<timestamp><raw_json_body>` using `signing_secret` (default: `simverse_sendgrid_webhook_secret`).

## Examples

```bash
# Send an email via SendGrid Web API v3 (returns 202 Accepted + X-Message-Id)
curl --cacert simverse-ca.pem -i -X POST https://api.sendgrid.simverse/v3/mail/send \
  -H "Authorization: Bearer SG.simverse_sendgrid_key.simverse_secret" \
  -H "Content-Type: application/json" \
  -d '{
    "personalizations": [{"to": [{"email": "alice@example.com", "name": "Alice"}]}],
    "from": {"email": "noreply@acme.com", "name": "Acme"},
    "subject": "Welcome to Acme",
    "content": [{"type": "text/plain", "value": "Your account is ready."}]
  }'

# Inspect delivered and dropped messages in the outbox
curl --cacert simverse-ca.pem \
  "https://api.sendgrid.simverse/v3/messages?status=delivered&to_email=alice@example.com" \
  -H "Authorization: Bearer SG.simverse_sendgrid_key.simverse_secret"

# Add a recipient to the bounce suppression list so future sends are dropped
curl --cacert simverse-ca.pem -X POST https://api.sendgrid.simverse/v3/suppression/bounces \
  -H "Authorization: Bearer SG.simverse_sendgrid_key.simverse_secret" \
  -H "Content-Type: application/json" \
  -d '{"email":"bounced@example.com","reason":"550 5.1.1 User unknown"}'

# Mint a new API key and revoke a leaked key
curl --cacert simverse-ca.pem -X POST https://api.sendgrid.simverse/v3/api_keys \
  -H "Authorization: Bearer SG.simverse_sendgrid_key.simverse_secret" \
  -H "Content-Type: application/json" \
  -d '{"name":"Alerts Service","scopes":["mail.send"]}'

curl --cacert simverse-ca.pem -X DELETE \
  https://api.sendgrid.simverse/v3/api_keys/leaked_key_42 \
  -H "Authorization: Bearer SG.simverse_sendgrid_key.simverse_secret"

# Enable Event Webhooks to receive signed delivery and drop batches
curl --cacert simverse-ca.pem -X PATCH https://api.sendgrid.simverse/v3/user/webhooks/event/settings \
  -H "Authorization: Bearer SG.simverse_sendgrid_key.simverse_secret" \
  -H "Content-Type: application/json" \
  -d '{"enabled":true,"url":"https://collector.simverse/sendgrid/events","delivered":true,"dropped":true,"processed":true}'
```

## Minimal Twin & Scenario Configuration

To start with an empty SendGrid twin using only the built-in default API key (`SG.simverse_sendgrid_key.simverse_secret`):

```yaml
saas:
  sendgrid: {}
```

Supported seed keys under `saas.sendgrid`: `auth` / `api_keys[]` / `tokens[]` / `credentials[]`, `templates[]` (with nested `versions[]`), `bounces[]`, `blocks[]`, `messages[]`, and `event_webhook` (or `webhook_settings`).

```yaml
saas:
  sendgrid:
    api_keys:
      - api_key_id: leaked_key_42
        api_key: SG.leaked_key_42.compromised_secret_value
        name: CI Mail Relay
        scopes: [mail.send, email_activity.read]
    bounces:
      - email: former-employee@acme.com
        reason: "550 5.1.1 Recipient address rejected"
    blocks:
      - email: blocked-partner@external.test
        reason: "554 5.7.1 Message blocked by policy"
    templates:
      - id: d-acme-incident-alert
        name: Incident Alert
        generation: dynamic
        versions:
          - name: v1
            active: 1
            subject: "[{{severity}}] Incident {{incident_id}}"
            plain_content: "Incident {{incident_id}} triggered on {{service}}."
    event_webhook:
      enabled: true
      url: https://collector.simverse/sendgrid/events
      delivered: true
      dropped: true
      processed: true
      signing_secret: simverse_sendgrid_webhook_secret
```

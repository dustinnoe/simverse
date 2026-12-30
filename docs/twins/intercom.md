# Intercom SaaS Twin

<span class="sv-pill">Hostnames: `intercom.simverse`, `api.intercom.simverse`</span>

The Intercom SaaS twin emulates the Intercom REST API v2 (`https://api.intercom.simverse/*`)—covering OAuth 2.0 token exchange, workspace and admin discovery, contacts with tag and company associations, companies with upsert-by-`company_id`, conversations with full reply/assignment/snooze/close/open state transitions and `conversation_parts` history, compound search queries, tags, data events, tickets, and HMAC-SHA1 signed outbound webhooks.

## Authentication

All REST API endpoints require an `Authorization: Bearer <access_token>` header carrying either an Intercom Access Token or an OAuth 2.0 access token minted from `POST /auth/eagle/token`. Callers may also pass an optional `Intercom-Version` header (for example `Intercom-Version: 2.11`); the twin echoes the requested version (defaulting to `2.11`) along with `X-Request-Id` and rate-limit headers.

Requests with missing headers, unsupported schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Intercom's `error.list` envelope:

```json
{
  "type": "error.list",
  "request_id": "000a1b2c3d4e5f60",
  "errors": [
    {
      "code": "unauthorized",
      "message": "Access Token Invalid"
    }
  ]
}
```

The OAuth 2.0 token endpoint (`POST /auth/eagle/token`) supports `authorization_code`, `client_credentials`, and `refresh_token` grants using form-encoded or JSON parameters (`client_id`, `client_secret`) or HTTP Basic Auth. Responses include both standard RFC 6749 fields (`access_token`, `refresh_token`, `token_type`, `expires_in`) and Intercom's legacy `type: "token"` / `token` fields.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Access Token | `dG9rSimverseIntercomToken` | `Authorization: Bearer dG9rSimverseIntercomToken` |
| OAuth 2.0 Client ID | `simverse-intercom-client` | `POST /auth/eagle/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-intercom-secret` | `POST /auth/eagle/token` (`client_secret` or HTTP Basic password) |

Additional access tokens, OAuth clients, and credentials can be seeded under `saas.intercom.tokens`, `saas.intercom.oauth_clients`, `saas.intercom.api_keys`, or `saas.intercom.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/auth/eagle/token` | Exchange `authorization_code`, `client_credentials`, or `refresh_token` for persistent Bearer tokens |
| `GET` | `/me` | Return the authenticated Intercom admin profile and workspace `app` metadata |
| `GET` | `/admins`, `/admins/{id}` | List workspace admins or retrieve a single admin by ID |
| `GET`, `POST` | `/contacts` | List contacts (supports `?per_page=`, `?starting_after=`, `?email=`, `?role=`) or create a `user`/`lead` contact |
| `GET`, `PUT`, `DELETE` | `/contacts/{id}` | Retrieve, update (merges `custom_attributes`), or delete a contact |
| `POST` | `/contacts/search` | Search contacts with Intercom query trees (`=`, `!=`, `~`, `!~`, `>`, `<`, `IN`, `NIN`, `AND`, `OR`) |
| `GET`, `POST`, `DELETE` | `/contacts/{id}/tags`, `/contacts/{id}/tags/{tag_id}` | List, attach (`{"id":"<tag_id>"}`), or detach tags on a contact |
| `GET`, `POST`, `DELETE` | `/contacts/{id}/companies`, `/contacts/{id}/companies/{company_id}` | List, attach, or detach companies on a contact |
| `GET`, `POST` | `/companies` | List companies (or look up a single company via `?company_id=` or `?name=`); `POST` creates or updates in place by `company_id` |
| `GET`, `PUT`, `DELETE` | `/companies/{id}` | Retrieve, update, or delete a company by internal ID |
| `GET` | `/companies/{id}/contacts` | List contacts associated with a company |
| `GET`, `POST` | `/conversations` | List conversations (optional `?state=open\|closed\|snoozed`) or start a new conversation |
| `GET`, `PUT` | `/conversations/{id}` | Retrieve full conversation with `conversation_parts`, or update `read`, `priority`, `title`, `state`, and `custom_attributes` |
| `POST` | `/conversations/{id}/reply` | Append `comment`/`reply`, `note`, `assignment`/`assign`, `close`, `open`, or `snoozed`/`snooze` parts and update conversation state (also aliased at `/conversations/{id}/parts`) |
| `POST` | `/conversations/search` | Search conversations using Intercom's compound query DSL (`state`, `admin_assignee_id`, `source.body`, `custom_attributes.*`, etc.) |
| `GET`, `POST`, `DELETE` | `/tags`, `/tags/{id}` | List tags, create (idempotent by name) or rename by ID, retrieve, or delete a tag |
| `POST`, `GET` | `/events` | Ingest a user data event (`202 Accepted`) or list events (`?type=user&email=...` / `user_id=...` / `intercom_user_id=...`) |
| `GET`, `POST` | `/tickets` | List tickets (optional `?state=`) or create a ticket linked to contacts |
| `GET`, `PUT` | `/tickets/{id}` | Retrieve or update ticket attributes, assignee, and state (`submitted`, `in_progress`, `waiting_on_customer`, `resolved`) |

!!! info "Outbound Webhook Signing"
    - Seeded webhooks declared under `saas.intercom.webhooks` receive asynchronous HTTP `POST` deliveries wrapped in Intercom's `notification_event` envelope whenever matching topics fire (for example `contact.user.created`, `conversation.admin.replied`, `conversation.admin.closed`, `company.created`, `event.created`, `ticket.created`, `ticket.state.updated`).
    - Every delivery includes an `X-Hub-Signature: sha1=<hmac_sha1_hex>` header computed over the raw JSON payload using the webhook's configured `secret` (defaulting to `simverse-intercom-secret` if omitted), along with `X-Intercom-Topic`.
    - Topic subscriptions support exact names, prefix wildcards (such as `conversation.*`), and `*`.

## Examples

```bash
# Verify workspace and admin identity with the built-in Access Token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  -H "Intercom-Version: 2.11" \
  https://api.intercom.simverse/me

# Exchange OAuth 2.0 client credentials for a fresh Bearer token
curl --cacert simverse-ca.pem -X POST \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials" \
  -d "client_id=simverse-intercom-client" \
  -d "client_secret=simverse-intercom-secret" \
  https://api.intercom.simverse/auth/eagle/token

# Create a user contact and search with an AND query
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  -H "Intercom-Version: 2.11" \
  -H "Content-Type: application/json" \
  -d '{"role":"user","external_id":"u-42","email":"alice@acme.simverse","name":"Alice Chen","custom_attributes":{"tier":"enterprise"}}' \
  https://api.intercom.simverse/contacts

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  -H "Intercom-Version: 2.11" \
  -H "Content-Type: application/json" \
  -d '{"query":{"operator":"AND","value":[{"field":"email","operator":"~","value":"acme.simverse"},{"field":"role","operator":"=","value":"user"}]}}' \
  https://api.intercom.simverse/contacts/search

# Reply to and close a conversation
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  -H "Intercom-Version: 2.11" \
  -H "Content-Type: application/json" \
  -d '{"message_type":"comment","type":"admin","body":"We rotated the SAML certificate—please retry login."}' \
  https://api.intercom.simverse/conversations/conv-1001/reply

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  -H "Intercom-Version: 2.11" \
  -H "Content-Type: application/json" \
  -d '{"message_type":"close","type":"admin","body":"Closing after customer confirmation."}' \
  https://api.intercom.simverse/conversations/conv-1001/reply

# Submit a data event (returns 202 Accepted) and query user events
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  -H "Content-Type: application/json" \
  -d '{"event_name":"sso-login-succeeded","email":"alice@acme.simverse","metadata":{"idp":"okta"}}' \
  https://api.intercom.simverse/events

curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer dG9rSimverseIntercomToken" \
  "https://api.intercom.simverse/events?type=user&email=alice@acme.simverse"
```

## Minimal Twin & Scenario Configuration

To start with an empty Intercom twin using the default workspace (`simverse01`), default admin (`500001`), and built-in credentials:

```yaml
saas:
  intercom: {}
```

Supported seed keys under `saas.intercom`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `app` (`id_code`, `name`, `timezone`, `region`), `admins[]`, `tags[]`, `companies[]`, `contacts[]` (with optional `tags[]` and `companies[]` IDs), `conversations[]` (with optional `conversation_parts[]`), `events[]`, `tickets[]`, and `webhooks[]` (`id`, `url`, `secret`, `topics[]`, `active`).

```yaml
saas:
  intercom:
    app:
      id_code: acme01
      name: Acme Customer Ops
      region: US
    tokens:
      - id: tok-support-bot
        owner: adm-alice
        email: alice@acme.simverse
        token: dG9rScenarioSupportBotToken
    admins:
      - id: adm-alice
        name: Alice Support
        email: alice@acme.simverse
        job_title: Tier 2 Engineer
    tags:
      - id: tag-vip
        name: VIP
    companies:
      - id: comp-globex
        company_id: globex-prod
        name: Globex Corp
        plan: Enterprise
        monthly_spend: 12000
    contacts:
      - id: cont-bob
        role: user
        external_id: usr-bob-01
        email: bob@globex.simverse
        name: Bob Rivera
        tags: [tag-vip]
        companies: [comp-globex]
    conversations:
      - id: conv-1001
        title: SSO assertion error
        state: open
        contact_id: cont-bob
        subject: SAML login broken
        body: Users receive HTTP 403 after IdP redirect.
    tickets:
      - id: tkt-501
        title: Migrate webhook endpoint to TLS 1.3
        state: in_progress
        admin_assignee_id: adm-alice
        contact_ids: [cont-bob]
    webhooks:
      - id: wh-ops-audit
        url: https://collector.simverse/intercom-events
        secret: intercom_scenario_hook_secret
        topics: ["conversation.*", "ticket.*"]
        active: true
```

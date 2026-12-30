# Mailchimp SaaS Twin

<span class="sv-pill">Hostnames: `mailchimp.simverse`, `us1.api.mailchimp.simverse`</span>

The Mailchimp SaaS twin emulates the Mailchimp Marketing API v3.0 (`/3.0/*`) and OAuth 2.0 token lifecycle (`https://us1.api.mailchimp.simverse/3.0/...`). It implements stateful audience (list) management, subscriber upsert with real lowercase MD5 `subscriber_hash` computation, tag activation and deactivation, static and saved segments, campaign creation/content/sending with live subscribed-recipient accounting, and real outbound list webhooks.

## Authentication

All `/3.0/*` endpoints enforce Mailchimp's two documented authentication schemes:

- **HTTP Basic Auth (API Key):** `Authorization: Basic base64("<any_username>:<api_key>")` — Mailchimp ignores the username and validates the password as the API key (for example, `-u anystring:simverse-mailchimp-key-us1`).
- **OAuth 2.0 Access Token:** `Authorization: Bearer <access_token>` or `Authorization: OAuth <access_token>`.

Requests with missing credentials, an unsupported scheme, an API key sent under `Bearer`, an OAuth token sent under `Basic`, or an unknown/revoked credential return HTTP `401 Unauthorized` with Mailchimp's RFC 7807 Problem Details JSON envelope (`Content-Type: application/problem+json; charset=utf-8`):

```json
{
  "type": "https://mailchimp.com/developer/marketing/docs/errors/",
  "title": "API Key Invalid",
  "status": 401,
  "detail": "Your API key may be invalid, or you've attempted to access the wrong data center.",
  "instance": "0195a3d8-..."
}
```

### OAuth 2.0 Endpoints

- `POST /oauth2/token` — Exchanges `authorization_code`, `client_credentials`, or `refresh_token` grants (form-encoded or JSON) for persistent access tokens (`mc_at_...`) and refresh tokens (`mc_rt_...`).
- `GET /oauth2/metadata` — Authenticated with `Authorization: OAuth <token>` (or `Bearer <token>`); returns the simulated data center (`us1`), account metadata, and API endpoint (`https://us1.api.mailchimp.simverse`).

### Built-in Default Credentials

| Credential Type | Identifier / Key | Value / Secret | Usage |
| :--- | :--- | :--- | :--- |
| API Key | `default-mailchimp-api-key` | `simverse-mailchimp-key-us1` | HTTP Basic: `anystring:simverse-mailchimp-key-us1` |
| OAuth Access Token | `default-mailchimp-oauth-token` | `simverse_mailchimp_oauth_token` | `Authorization: Bearer simverse_mailchimp_oauth_token` (or `OAuth`) |
| OAuth 2.0 Client | `simverse-mailchimp-client` | `simverse-mailchimp-secret` | `POST /oauth2/token` (`client_id` + `client_secret`) |

Additional API keys, OAuth tokens, and OAuth clients can be seeded under `saas.mailchimp.api_keys`, `saas.mailchimp.tokens`, `saas.mailchimp.oauth_clients`, `saas.mailchimp.credentials`, or `saas.mailchimp.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/` | Unauthenticated service health probe (`{"service":"simverse-mailchimp","status":"ok","api_version":"3.0","dc":"us1"}`) |
| `POST` | `/oauth2/token` | Mint persistent OAuth 2.0 access and refresh tokens |
| `GET` | `/oauth2/metadata` | Return account metadata and API base URL for an OAuth access token |
| `GET` | `/3.0/` | Return authenticated account summary and total subscriber count |
| `GET` | `/3.0/ping` | Verify API credentials (`{"health_status":"Everything's Chimpy!"}`) |
| `GET`, `POST` | `/3.0/lists` | List audiences (supports `count`, `offset`, `email`, `since_date_created`, `before_date_created`) or create a new audience |
| `GET`, `PATCH`, `DELETE` | `/3.0/lists/{list_id}` | Fetch (with live `stats`), update, or delete an audience and its child records (`204`) |
| `GET`, `POST` | `/3.0/lists/{list_id}/members` | List subscribers (filterable by `status`, `email_type`, `vip_only`, `unique_email_id`, timestamps) or add a subscriber (`400 Member Exists` on duplicate) |
| `GET`, `PATCH`, `PUT`, `DELETE` | `/3.0/lists/{list_id}/members/{subscriber_hash}` | Fetch, partially update, upsert (`PUT` uses `status_if_new` when creating), or delete (`204`) a subscriber identified by lowercase MD5 of lowercased email |
| `POST` | `/3.0/lists/{list_id}/members/{subscriber_hash}/actions/delete-permanent` | Permanently remove a member from the audience (`204`) |
| `GET`, `POST` | `/3.0/lists/{list_id}/members/{subscriber_hash}/tags` | List a member's tags or activate/deactivate tags (`{"tags":[{"name":"...","status":"active|inactive"}]}`, returns `204`) |
| `GET`, `POST` | `/3.0/lists/{list_id}/segments` | List segments (filterable by `type=static|saved`) or create a static or saved segment |
| `GET`, `PATCH`, `DELETE` | `/3.0/lists/{list_id}/segments/{segment_id}` | Retrieve, update, or delete (`204`) a segment |
| `GET`, `POST`, `DELETE` | `/3.0/lists/{list_id}/segments/{segment_id}/members` | List, add (`POST`), or remove (`DELETE .../members/{subscriber_hash}`) members of a static segment |
| `GET`, `POST` | `/3.0/campaigns` | List campaigns (filterable by `status`, `type`, `list_id`, `folder_id`, timestamps) or create a draft (`status: "save"`) campaign |
| `GET`, `PATCH`, `DELETE` | `/3.0/campaigns/{campaign_id}` | Retrieve, update (draft campaigns only), or delete (`204`) a campaign |
| `GET`, `PUT` | `/3.0/campaigns/{campaign_id}/content` | Fetch or set HTML, plain-text, URL, or template section content for a campaign |
| `POST` | `/3.0/campaigns/{campaign_id}/actions/send` | Transition a campaign from `save` to `sent`, record `emails_sent` and `recipients.recipient_count` from subscribed list members, fire `campaign` webhooks, and return `204` |
| `GET`, `POST` | `/3.0/lists/{list_id}/webhooks` | List or register list webhooks (`events`: `subscribe`, `unsubscribe`, `profile`, `cleaned`, `upemail`, `campaign`) |
| `GET`, `PATCH`, `DELETE` | `/3.0/lists/{list_id}/webhooks/{webhook_id}` | Retrieve, update, or delete (`204`) a list webhook |

!!! info "Outbound Webhook Delivery & Signatures"
    When list member mutations (`subscribe`, `unsubscribe`, `profile`, `cleaned`, `upemail`) or campaign sends (`campaign`) match a registered webhook with `sources.api: true`, the twin asynchronously sends an HTTP `POST` encoded as `application/x-www-form-urlencoded` (matching Mailchimp's `type`, `fired_at`, and `data[...]` fields) with `User-Agent: MailChimp`, `X-Mailchimp-Event: <type>`, and `X-Mailchimp-Signature: sha256=<hex_hmac_sha256>` signed over the raw body using the webhook's `secret` (defaulting to `simverse-mailchimp-webhook-secret`).

## Examples

```bash
# Verify credentials with HTTP Basic Auth (username is ignored by Mailchimp)
curl --cacert simverse-ca.pem -u anystring:simverse-mailchimp-key-us1 \
  https://us1.api.mailchimp.simverse/3.0/ping

# Exchange OAuth 2.0 client credentials for a Bearer access token
curl --cacert simverse-ca.pem -X POST https://mailchimp.simverse/oauth2/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials" \
  -d "client_id=simverse-mailchimp-client" \
  -d "client_secret=simverse-mailchimp-secret"

# Create an audience (list)
curl --cacert simverse-ca.pem -X POST https://us1.api.mailchimp.simverse/3.0/lists \
  -u anystring:simverse-mailchimp-key-us1 \
  -H "Content-Type: application/json" \
  -d '{"name":"Product Announcements","permission_reminder":"You opted in on acme.simverse."}'

# Upsert a subscriber by MD5("alice@acme.simverse") using Bearer OAuth token
SUB_HASH=$(printf '%s' 'alice@acme.simverse' | md5sum | awk '{print $1}')
curl --cacert simverse-ca.pem -X PUT \
  "https://us1.api.mailchimp.simverse/3.0/lists/<list_id>/members/${SUB_HASH}" \
  -H "Authorization: Bearer simverse_mailchimp_oauth_token" \
  -H "Content-Type: application/json" \
  -d '{"email_address":"alice@acme.simverse","status_if_new":"subscribed","merge_fields":{"FNAME":"Alice","LNAME":"Chen"}}'

# Activate and deactivate member tags (returns 204 No Content)
curl --cacert simverse-ca.pem -X POST \
  "https://us1.api.mailchimp.simverse/3.0/lists/<list_id>/members/${SUB_HASH}/tags" \
  -u anystring:simverse-mailchimp-key-us1 \
  -H "Content-Type: application/json" \
  -d '{"tags":[{"name":"enterprise","status":"active"},{"name":"trial","status":"inactive"}]}'

# Create a campaign, set HTML content, and send it (returns 204 No Content)
curl --cacert simverse-ca.pem -X POST https://us1.api.mailchimp.simverse/3.0/campaigns \
  -u anystring:simverse-mailchimp-key-us1 \
  -H "Content-Type: application/json" \
  -d '{"type":"regular","recipients":{"list_id":"<list_id>"},"settings":{"subject_line":"Release Notes","from_name":"Acme Team","reply_to":"news@acme.simverse"}}'

curl --cacert simverse-ca.pem -X PUT \
  https://us1.api.mailchimp.simverse/3.0/campaigns/<campaign_id>/content \
  -u anystring:simverse-mailchimp-key-us1 \
  -H "Content-Type: application/json" \
  -d '{"html":"<h1>Release Notes</h1><p>Now available.</p>","plain_text":"Release Notes - Now available."}'

curl --cacert simverse-ca.pem -X POST \
  https://us1.api.mailchimp.simverse/3.0/campaigns/<campaign_id>/actions/send \
  -u anystring:simverse-mailchimp-key-us1
```

## Minimal Twin & Scenario Configuration

To start with an empty Mailchimp twin using only the built-in default API key (`simverse-mailchimp-key-us1`), OAuth access token (`simverse_mailchimp_oauth_token`), and OAuth client (`simverse-mailchimp-client` / `simverse-mailchimp-secret`):

```yaml
saas:
  mailchimp: {}
```

Supported seed keys under `saas.mailchimp`: `auth` / `api_keys[]` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `lists[]`, `members[]`, `segments[]`, `campaigns[]` (supports inline `html` and `plain_text`), and `webhooks[]`.

```yaml
saas:
  mailchimp:
    api_keys:
      - acme-marketing-key-us1
    lists:
      - id: aud01acme0
        name: Acme Product Updates
        permission_reminder: "You subscribed at acme.simverse."
    members:
      - list_id: aud01acme0
        email_address: alice@acme.simverse
        status: subscribed
        merge_fields:
          FNAME: Alice
          LNAME: Chen
        tags: [enterprise, beta]
      - list_id: aud01acme0
        email_address: bob@acme.simverse
        status: unsubscribed
        merge_fields:
          FNAME: Bob
          LNAME: Miller
    segments:
      - id: 1001
        list_id: aud01acme0
        name: Enterprise Accounts
        static_segment:
          - alice@acme.simverse
    campaigns:
      - id: camp01launch
        type: regular
        recipients:
          list_id: aud01acme0
        settings:
          subject_line: "Q4 Platform Update"
          title: "Q4 Launch"
          from_name: "Acme Product"
          reply_to: "product@acme.simverse"
        html: "<h1>Q4 Platform Update</h1>"
        plain_text: "Q4 Platform Update"
    webhooks:
      - id: hook01acme
        list_id: aud01acme0
        url: https://collector.simverse/mailchimp-events
        events:
          subscribe: true
          unsubscribe: true
          profile: true
          campaign: true
```

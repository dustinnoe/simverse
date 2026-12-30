# Discord SaaS Twin

<span class="sv-pill">Hostnames: `discord.simverse`</span>

The Discord SaaS twin emulates the Discord HTTP REST API v10 (`https://discord.simverse/api/v10/*`, with `/api/*` accepted as an alias)—covering OAuth 2.0 token exchange and revocation, users, guilds, channels, roles, members, bans, messages with embeds/components/replies, threads, emoji reactions, and unauthenticated token-URL incoming webhooks. All generated identifiers use 64-bit Discord Snowflake numeric strings.

## Authentication

Protected `/api/v10/*` endpoints require a valid `Authorization` header matching one of Discord's documented schemes:

1. **Bot authentication:** `Authorization: Bot <bot_token>`
2. **OAuth 2.0 Bearer authentication:** `Authorization: Bearer <oauth_access_token>` (using a built-in/seeded Bearer token or an access token minted from `POST /api/v10/oauth2/token`)
3. **Incoming webhook token URLs (unauthenticated):** `POST /api/v10/webhooks/{webhook_id}/{webhook_token}` (and `GET`/`PATCH`/`DELETE` on the same path) authenticate using the webhook's secret `{webhook_token}` in the URL path without an `Authorization` header.

Protected requests with missing headers, wrong schemes (such as `Basic`, `Token`, or using a Bot token under `Bearer`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Discord's standard JSON error envelope:

```json
{"message":"401: Unauthorized","code":0}
```

Token-URL webhook calls with an incorrect webhook token return HTTP `401` with `{"message":"Invalid Webhook Token","code":50027}`.

### OAuth 2.0 Endpoints

- **Token endpoint:** `POST https://discord.simverse/api/v10/oauth2/token` — accepts `application/x-www-form-urlencoded` or JSON bodies and supports `authorization_code`, `refresh_token`, and `client_credentials` grants using client credentials in the request body or via HTTP Basic Auth.
- **Revocation endpoint:** `POST https://discord.simverse/api/v10/oauth2/token/revoke` — revokes an access or refresh token so subsequent API calls fail with `401: Unauthorized`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Bot Token | `MTsimverse.discord.bot_token` | `Authorization: Bot MTsimverse.discord.bot_token` |
| OAuth 2.0 Bearer Token | `simverse_discord_oauth_token` | `Authorization: Bearer simverse_discord_oauth_token` |
| OAuth 2.0 Client ID | `simverse-discord-client` | `POST /api/v10/oauth2/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-discord-secret` | `POST /api/v10/oauth2/token` (`client_secret` or HTTP Basic password) |

Additional Bot tokens, Bearer tokens, and OAuth clients can be seeded under `saas.discord.tokens`, `saas.discord.oauth_clients`, or `saas.discord.auth`.

## Supported Endpoints

All routes below are available under both `/api/v10/...` and `/api/...`.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/api/v10/oauth2/token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for Bearer access and refresh tokens |
| `POST` | `/api/v10/oauth2/token/revoke` | Revoke an OAuth 2.0 access or refresh token |
| `GET` | `/api/v10/oauth2/@me` | Inspect the current OAuth 2.0 authorization, scopes, and user |
| `GET`, `PATCH` | `/api/v10/users/@me` | Retrieve or update the authenticated bot or user profile |
| `GET` | `/api/v10/users/@me/guilds` | List partial guild summaries for guilds owned or joined by the caller |
| `GET` | `/api/v10/users/{user_id}` | Fetch a user by Snowflake ID |
| `GET`, `POST` | `/api/v10/guilds` | List all guilds or create a guild (auto-creates the `@everyone` role and owner membership) |
| `GET`, `PATCH`, `DELETE` | `/api/v10/guilds/{guild_id}` | Retrieve, modify, or delete a guild (cascades channels, roles, members, bans) |
| `GET`, `POST` | `/api/v10/guilds/{guild_id}/channels` | List non-thread guild channels or create a new channel |
| `GET`, `PATCH`, `DELETE` | `/api/v10/channels/{channel_id}` | Retrieve, modify, or delete a channel or thread (`DELETE` returns `200 OK` with the deleted channel) |
| `GET`, `POST` | `/api/v10/guilds/{guild_id}/roles` | List or create guild roles |
| `PATCH`, `DELETE` | `/api/v10/guilds/{guild_id}/roles/{role_id}` | Update or delete a guild role (deleting strips the role from members; `@everyone` cannot be deleted) |
| `GET` | `/api/v10/guilds/{guild_id}/members` | List guild members (supports `?limit=`, `?after=`, `?before=`) |
| `GET` | `/api/v10/guilds/{guild_id}/members/search` | Search guild members by username or nickname (`?query=`) |
| `GET`, `PUT`, `PATCH`, `DELETE` | `/api/v10/guilds/{guild_id}/members/{user_id}` | Retrieve, add, modify (`nick`, `roles`, `mute`, `deaf`), or kick a guild member |
| `PUT`, `DELETE` | `/api/v10/guilds/{guild_id}/members/{user_id}/roles/{role_id}` | Assign or remove a role on a guild member |
| `GET` | `/api/v10/guilds/{guild_id}/bans` | List guild bans with user objects and audit reasons |
| `GET`, `PUT`, `DELETE` | `/api/v10/guilds/{guild_id}/bans/{user_id}` | Inspect, create (accepts `X-Audit-Log-Reason` or JSON `reason` and removes membership), or revoke a guild ban |
| `GET`, `POST` | `/api/v10/channels/{channel_id}/messages` | List messages newest-first (`?limit=`, `?before=`, `?after=`, `?around=`) or post a message (`content`, `embeds`, `components`, `message_reference`) |
| `GET`, `PATCH`, `DELETE` | `/api/v10/channels/{channel_id}/messages/{msg_id}` | Retrieve, edit (sets `edited_timestamp`), or delete a message |
| `POST` | `/api/v10/channels/{channel_id}/threads` | Start a standalone public or private thread under a channel |
| `POST` | `/api/v10/channels/{channel_id}/messages/{msg_id}/threads` | Start a thread attached to an existing message (thread ID matches `msg_id`) |
| `PUT`, `DELETE` | `/api/v10/channels/{channel_id}/messages/{msg_id}/reactions/{emoji}/@me` | Add or remove the caller's Unicode or custom (`name:id`) reaction on a message |
| `GET` | `/api/v10/channels/{channel_id}/messages/{msg_id}/reactions/{emoji}` | List users who reacted with the specified emoji |
| `GET`, `POST` | `/api/v10/channels/{channel_id}/webhooks` | List or create incoming channel webhooks (returns secret `token` and `url`) |
| `GET`, `PATCH`, `DELETE` | `/api/v10/webhooks/{id}` | Inspect, modify, or delete a webhook using Bot/Bearer auth |
| `POST` | `/api/v10/webhooks/{id}/{token}` | Execute an incoming webhook without an `Authorization` header (returns `204 No Content`, or `200 OK` with the created message when `?wait=true`) |
| `GET`, `PATCH`, `DELETE` | `/api/v10/webhooks/{id}/{token}` | Inspect, update, or delete a webhook authenticated solely by its secret path token |
| `GET`, `PATCH`, `DELETE` | `/api/v10/webhooks/{id}/{token}/messages/{msg_id}` | Fetch, edit, or delete a message posted by that webhook |

!!! info "Outbound Event Webhooks"
    In addition to Discord's incoming token-URL channel webhooks, scenarios can register outbound event listeners under `saas.discord.event_webhooks[]` (`url`, `secret`, `events[]`). Matching mutations (such as `MESSAGE_CREATE`, `GUILD_CREATE`, `GUILD_BAN_ADD`, and `THREAD_CREATE`) are delivered asynchronously via HTTP `POST` with `X-Discord-Event`, `X-Signature-Timestamp`, and `X-Signature-SHA256` (hex HMAC-SHA256 over `timestamp + rawBody`).

## Examples

```bash
# Verify bot identity using the built-in Bot token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bot MTsimverse.discord.bot_token" \
  https://discord.simverse/api/v10/users/@me

# Exchange an OAuth 2.0 authorization code for a Bearer token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=authorization_code" \
  -d "client_id=simverse-discord-client" \
  -d "client_secret=simverse-discord-secret" \
  -d "code=authz_code_42" \
  https://discord.simverse/api/v10/oauth2/token

# Create a guild, channel, and post an embed alert
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bot MTsimverse.discord.bot_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme SecOps"}' \
  https://discord.simverse/api/v10/guilds

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bot MTsimverse.discord.bot_token" \
  -H "Content-Type: application/json" \
  -d '{"content":"Incident SEC-404 opened","embeds":[{"title":"Critical Alert","color":15158332}]}' \
  https://discord.simverse/api/v10/channels/1200000000000002000/messages

# Execute a channel webhook without an Authorization header (?wait=true returns the created message)
curl --cacert simverse-ca.pem -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"SIEM Forwarder","content":"Suspicious token activity detected on build-01."}' \
  "https://discord.simverse/api/v10/webhooks/1200000000000004000/seeded_siem_secret_tok?wait=true"
```

## Minimal Twin & Scenario Configuration

To start with an empty Discord twin using only the built-in default Bot/OAuth credentials:

```yaml
saas:
  discord: {}
```

Supported seed keys under `saas.discord`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `guilds[]` (with optional nested `roles[]`, `channels[]`, `members[]`, `bans[]`), `channels[]` (with optional nested `messages[]` and `webhooks[]`), `roles[]`, `members[]`, `bans[]`, `messages[]`, `webhooks[]`, and `event_webhooks[]`.

```yaml
saas:
  discord:
    tokens:
      - id: bot-soc
        kind: bot
        owner: "1200000000000000001"
        token: MTsecops.custom.bot_token
    users:
      - id: "1200000000000000777"
        username: alice-soc
        global_name: Alice Chen
    guilds:
      - id: "1200000000000001000"
        name: Acme SecOps
        roles:
          - id: "1200000000000001100"
            name: Incident Commander
            permissions: "8"
        members:
          - user_id: "1200000000000000777"
            nick: Alice (On-Call)
            roles: ["1200000000000001100"]
        channels:
          - id: "1200000000000002000"
            name: incidents
            type: 0
            topic: "Security incident coordination"
            messages:
              - id: "1200000000000003000"
                author_id: "1200000000000000777"
                content: "Monitoring elevated egress on prod-worker-02."
            webhooks:
              - id: "1200000000000004000"
                name: SIEM Forwarder
                token: seeded_siem_secret_tok
```

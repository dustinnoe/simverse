# Slack SaaS Twin

<span class="sv-pill">Hostnames: `slack.simverse`, `api.slack.simverse`</span>

The Slack SaaS twin implements the Slack Web API style (`{"ok": true, ...}` responses) accepting both JSON and `application/x-www-form-urlencoded` bodies as well as query parameters.

## Supported Methods

| Endpoint | Behavior |
| :--- | :--- |
| `/api/auth.test` | Returns simulated workspace identity (`Simverse Lab`, `T00000001`) |
| `/api/conversations.list` | Lists all seeded and created channels |
| `/api/conversations.create` | Creates a public or private channel and emits `channel_created` |
| `/api/conversations.info` | Looks up a channel by ID (`C00000001`) or name (`secops`) |
| `/api/conversations.history` | Lists channel messages newest-first |
| `/api/conversations.archive` | Archives a channel and emits `channel_archive` |
| `/api/chat.postMessage` | Posts a message (resolving channel ID or `#name`) and emits `message` |
| `/api/chat.update` | Edits a message by `channel` + `ts` |
| `/api/chat.delete` | Deletes a message by `channel` + `ts` |
| `/api/users.list`, `/api/users.info` | Lists or inspects workspace members |
| `/api/admin.users.revoke`, `/api/admin.users.session.reset` | Marks a user's session revoked and emits `user_session_revoked` |
| `/api/events.list` | Returns all emitted Slack events for test assertions |

## Example Usage

```bash
# Post an incident alert to #secops
curl --cacert simverse-ca.pem -X POST https://slack.simverse/api/chat.postMessage \
  -H "Content-Type: application/json" \
  -d '{"channel":"secops","text":"Contained SEC-404: PAT revoked and firewall updated."}'

# Revoke a compromised account's Slack session
curl --cacert simverse-ca.pem -X POST https://slack.simverse/api/admin.users.revoke \
  -H "Content-Type: application/json" \
  -d '{"user_id":"U00000099"}'
```

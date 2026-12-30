# Trello SaaS Twin

<span class="sv-pill">Hostnames: `trello.simverse`, `api.trello.simverse`</span>

The Trello SaaS twin emulates the Trello REST API v1 (`/1/*`)—member profiles, boards, lists, labels, cards (including cross-list moves, archiving, checklists, check items, and comments), full-text search with modifiers, token revocation, and real outbound webhooks signed with `X-Trello-Webhook`.

## Authentication

All `/1/*` endpoints require a valid Trello API key and API token pair supplied through one of Trello's documented authentication mechanisms:

1. **Query parameters:** `?key=<api_key>&token=<api_token>` on any HTTP method.
2. **Request body parameters (`POST` / `PUT`):** `key` and `token` fields in either an `application/json` or `application/x-www-form-urlencoded` body.
3. **OAuth 1.0 `Authorization` header:** `Authorization: OAuth oauth_consumer_key="<api_key>", oauth_token="<api_token>"`.

Trello does **not** use OAuth 2.0 Bearer tokens. Requests that omit credentials, send `Authorization: Bearer ...` or `Basic ...`, use an unknown API key, or present an invalid or revoked token receive `401 Unauthorized` with Trello's error response:

```json
{
  "message": "invalid key",
  "error": "UNAUTHORIZED"
}
```

When the API key is recognized but the token is missing, unknown, expired, or revoked, the twin returns `401 Unauthorized` with `"message": "invalid token"`.

### Built-in Default Credentials

| Credential | Value | Usage |
| :--- | :--- | :--- |
| API Key | `simverse_trello_api_key` | `?key=simverse_trello_api_key` or `oauth_consumer_key="simverse_trello_api_key"` |
| API Token | `ATTA_simverse_trello_token` | `&token=ATTA_simverse_trello_token` or `oauth_token="ATTA_simverse_trello_token"` |
| OAuth / API Secret | `simverse_trello_api_secret` | HMAC-SHA1 key used to compute `X-Trello-Webhook` signatures |

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/1/members/me` | Return the authenticated member profile and `idBoards` |
| `GET` | `/1/members/me/boards` | List boards accessible to the authenticated member (`?filter=all\|open\|closed`) |
| `GET` | `/1/members/{idOrUsername}` | Look up a member by ID or username |
| `GET`, `POST` | `/1/boards` | List all boards or create a board (supports `defaultLists` and `defaultLabels`) |
| `GET`, `PUT`, `DELETE` | `/1/boards/{id}` | Fetch, update, or cascade-delete a board |
| `GET`, `POST` | `/1/boards/{id}/lists` | List (`?filter=open\|closed\|all`) or create lists on a board |
| `GET` | `/1/boards/{id}/cards` | List cards on a board (`?filter=open\|closed\|all`) |
| `GET`, `POST` | `/1/boards/{id}/labels` | List or create labels on a board |
| `POST` | `/1/lists` | Create a list by passing `name` and `idBoard` |
| `GET`, `PUT` | `/1/lists/{id}` | Fetch or update list `name`, `closed`, `pos`, `idBoard`, or `subscribed` |
| `PUT` | `/1/lists/{id}/closed` | Archive or reopen a list (`value=true\|false`) |
| `GET` | `/1/lists/{id}/cards` | List cards in a list (`?filter=open\|closed\|all`) |
| `POST` | `/1/cards` | Create a card via query params or JSON/form body (`idList`, `name`, `desc`, `pos`, `due`, `idMembers`, `idLabels`) |
| `GET`, `PUT`, `DELETE` | `/1/cards/{id}` | Fetch, update (move lists via `idList`, archive via `closed`), or delete a card |
| `GET`, `POST` | `/1/cards/{id}/checklists` | List or create checklists on a card |
| `POST`, `DELETE` | `/1/checklists/{id}/checkItems` | Add or remove check items on a checklist |
| `PUT` | `/1/cards/{id}/checkItem/{idCheckItem}` | Update a check item's `state` (`complete` or `incomplete`), `name`, or `pos` |
| `POST` | `/1/cards/{id}/actions/comments` | Append a `commentCard` action to a card (`text`) |
| `GET` | `/1/cards/{id}/actions` | List card activity newest-first (`?filter=commentCard,...&limit=N`) |
| `POST`, `DELETE` | `/1/cards/{id}/idLabels` | Attach (`value=<labelId>`) or remove (`DELETE .../idLabels/{idLabel}`) labels on a card |
| `GET` | `/1/search` | Search boards and cards via `?query=...` (supports `modelTypes`, `is:open`, `is:archived`, `board:`, `list:`, `label:`) |
| `GET`, `POST` | `/1/webhooks` | List or register webhooks (validates `callbackURL` and existing `idModel`) |
| `GET`, `PUT`, `DELETE` | `/1/webhooks/{id}` | Inspect, update, or delete a webhook |
| `GET`, `DELETE` | `/1/tokens/{token}` | Inspect token metadata or revoke an API token |

!!! info "Outbound Webhook Signing (`X-Trello-Webhook`)"
    When a board, list, or card watched by an active webhook is mutated, the twin dispatches an asynchronous HTTP `POST` request to `callbackURL` containing `model`, `action`, and `webhook` JSON fields. The request includes the `X-Trello-Webhook` header computed as `base64(HMAC-SHA1(secret, body + callbackURL))`, matching Trello's documented verification algorithm.

## Example: Boards, Cards, Checklists & Webhooks

```bash
# Verify authentication using Trello's OAuth Authorization header
curl --cacert simverse-ca.pem \
  -H 'Authorization: OAuth oauth_consumer_key="simverse_trello_api_key", oauth_token="ATTA_simverse_trello_token"' \
  https://api.trello.simverse/1/members/me

# Create a board using query parameter credentials
curl --cacert simverse-ca.pem -X POST \
  "https://api.trello.simverse/1/boards?name=Incident+Response&key=simverse_trello_api_key&token=ATTA_simverse_trello_token"

# Create a card in a list with a JSON body
curl --cacert simverse-ca.pem -X POST \
  -H 'Authorization: OAuth oauth_consumer_key="simverse_trello_api_key", oauth_token="ATTA_simverse_trello_token"' \
  -H "Content-Type: application/json" \
  -d '{"idList":"650000000000000000000020","name":"Rotate API keys","desc":"Quarterly credential rotation"}' \
  https://api.trello.simverse/1/cards

# Move a card to another list and add a comment
curl --cacert simverse-ca.pem -X PUT \
  -H "Content-Type: application/json" \
  -d '{"key":"simverse_trello_api_key","token":"ATTA_simverse_trello_token","idList":"650000000000000000000021"}' \
  https://api.trello.simverse/1/cards/650000000000000000000030

curl --cacert simverse-ca.pem -X POST \
  "https://api.trello.simverse/1/cards/650000000000000000000030/actions/comments?key=simverse_trello_api_key&token=ATTA_simverse_trello_token" \
  -H "Content-Type: application/json" \
  -d '{"text":"Moved to In Progress after triage."}'

# Search boards and cards
curl --cacert simverse-ca.pem -G \
  --data-urlencode "query=Rotate" \
  --data-urlencode "key=simverse_trello_api_key" \
  --data-urlencode "token=ATTA_simverse_trello_token" \
  https://api.trello.simverse/1/search
```

## Minimal Twin & Scenario Configuration

To seed an empty Trello twin with only the built-in default credentials:

```yaml
saas:
  trello: {}
```

Supported seed keys under `saas.trello`: `auth` / `credentials[]` / `tokens[]` / `api_keys[]`, `members[]`, `boards[]` (with optional nested `labels[]`, `lists[]`, and `cards[]`), `labels[]`, `lists[]`, `cards[]` (with optional nested `checklists[]` and `comments[]`), `checklists[]`, `comments[]`, and `webhooks[]`.

```yaml
saas:
  trello:
    credentials:
      - id: cred-soc-bot
        key: soc_bot_api_key
        token: ATTA_soc_bot_token_01
        client_secret: soc_bot_webhook_secret
        owner: alice
        email: alice@acme.simverse
    members:
      - id: "5f0000000000000000000099"
        username: alice
        fullName: Alice Security
        email: alice@acme.simverse
    boards:
      - id: "650000000000000000000001"
        name: SOC Playbooks
        desc: Active incident tracking
        labels:
          - id: "650000000000000000000010"
            name: P1-Critical
            color: red
        lists:
          - id: "650000000000000000000020"
            name: Triage
            cards:
              - id: "650000000000000000000030"
                name: Investigate anomalous DNS traffic
                desc: Inspect outbound resolver logs
                idLabels: ["650000000000000000000010"]
                checklists:
                  - name: Containment
                    checkItems:
                      - name: Block C2 domain
                        state: incomplete
    webhooks:
      - description: SOC board watcher
        idModel: "650000000000000000000001"
        callbackURL: https://hooks.acme.simverse/trello
        secret: soc_bot_webhook_secret
```

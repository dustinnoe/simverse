# Microsoft 365 (Graph) SaaS Twin

<span class="sv-pill">Hostnames: `microsoft365.simverse`, `graph.simverse`, `graph.microsoft.simverse`, `login.microsoftonline.simverse`</span>

The Microsoft 365 SaaS twin emulates the **Microsoft Entra ID** OAuth 2.0 token service alongside core **Microsoft Graph** (`/v1.0/*` and `/beta/*`) workloads: directory users and groups, session revocation, Outlook Mail and Calendar, OneDrive files, SharePoint sites and lists, Microsoft Teams channels and chats, change-notification subscriptions, and Defender Security Alerts v2. All state is persisted through Simverse's `RecordRepository` so snapshots, rollbacks, and resets behave deterministically.

## Authentication

All Microsoft Graph endpoints under `/v1.0/*` and `/beta/*` require an OAuth 2.0 Bearer token passed in the `Authorization` header:

```text
Authorization: Bearer <access_token>
```

Requests with a missing header, a non-Bearer scheme, or an unknown, expired, or revoked token receive HTTP `401 Unauthorized` with the standard Microsoft Graph error envelope:

```json
{
  "error": {
    "code": "InvalidAuthenticationToken",
    "message": "Access token is empty or invalid."
  }
}
```

### Entra ID OAuth 2.0 Token Endpoint

You can mint persistent access and refresh tokens via the Entra ID v2.0 token endpoint on `login.microsoftonline.simverse` (or `microsoft365.simverse`):

- **Token Endpoint:** `POST https://login.microsoftonline.simverse/{tenant}/oauth2/v2.0/token`
- **OIDC Discovery:** `GET https://login.microsoftonline.simverse/{tenant}/v2.0/.well-known/openid-configuration`
- **Supported Grant Types:** `client_credentials`, `authorization_code`, `refresh_token`

### Built-in Default Credentials

| Credential Type | Value | Notes |
| :--- | :--- | :--- |
| Bearer Access Token | `eyJ0eXAi.simverse-msgraph-token` | Pre-authorized for `user-me` (`admin@simverse.onmicrosoft.com`) |
| OAuth `client_id` | `simverse-ms-client` | Accepted on tenant `common` or `simverse-tenant` |
| OAuth `client_secret` | `simverse-ms-secret` | Paired with `simverse-ms-client` |

Additional tokens and OAuth clients can be seeded in scenarios under `saas.microsoft365.auth`, `tokens`, or `oauth_clients`.

## Supported Endpoints

All Microsoft Graph paths below work under both `/v1.0/` and `/beta/` prefixes. Collection `GET` endpoints return standard OData envelopes (`@odata.context`, `value`) and support `$top`, `$skip`, `$count=true`, `$select`, and `$filter` (`eq`, `ne`, `startswith`, `contains`, `and`, `or`).

### Entra ID & Directory

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/{tenant}/oauth2/v2.0/token` | Mint OAuth 2.0 access and refresh tokens (`client_credentials`, `authorization_code`, `refresh_token`) |
| `GET` | `/{tenant}/v2.0/.well-known/openid-configuration` | Return OIDC v2.0 discovery metadata |
| `GET`, `PATCH` | `/v1.0/me` | Inspect or update the authenticated caller's profile |
| `GET`, `POST` | `/v1.0/users` | List or create Entra ID users |
| `GET`, `PATCH`, `DELETE` | `/v1.0/users/{id}` | Fetch (by ID or UPN), update, or delete a user |
| `POST` | `/v1.0/users/{id}/revokeSignInSessions` | Revoke active tokens owned by the user and return `{"value": true}` |
| `GET`, `POST` | `/v1.0/groups` | List or create Entra ID security or M365 groups |
| `GET`, `PATCH`, `DELETE` | `/v1.0/groups/{id}` | Inspect, update, or delete a group |
| `GET` | `/v1.0/groups/{id}/members` | List full member user objects in a group |
| `GET`, `POST`, `DELETE` | `/v1.0/groups/{id}/members/$ref` | List, add (`{"@odata.id": "..."}`), or remove group member references (also supports `DELETE /v1.0/groups/{id}/members/{memberId}/$ref`) |

### Outlook Mail & Calendar

Mail and Calendar endpoints are available under both `/v1.0/me/...` and `/v1.0/users/{id}/...`:

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/v1.0/me/messages` | List messages or create a draft message |
| `GET`, `PATCH`, `DELETE` | `/v1.0/me/messages/{msgId}` | Inspect, update (`isRead`, `subject`, `body`, `categories`), or delete a message |
| `POST` | `/v1.0/me/sendMail` | Send email (`202 Accepted`), save to `sentitems`, and deliver to matching directory recipients' `inbox` |
| `POST` | `/v1.0/me/messages/{msgId}/reply` | Reply to a message and deliver to the original sender |
| `POST` | `/v1.0/me/messages/{msgId}/move` | Move a message to another folder (`destinationId`, e.g., `deleteditems`, `archive`) |
| `GET` | `/v1.0/me/mailFolders` | List well-known and custom mail folders with live `totalItemCount` and `unreadItemCount` |
| `GET` | `/v1.0/me/mailFolders/{folderId}/messages` | List messages inside a specific folder (`inbox`, `sentitems`, `drafts`, `deleteditems`, or folder ID) |
| `GET`, `POST` | `/v1.0/me/events` | List or schedule calendar events |
| `GET`, `PATCH`, `DELETE` | `/v1.0/me/events/{eventId}` | Inspect, update, or cancel/delete a calendar event |
| `GET` | `/v1.0/me/calendarView?startDateTime=...&endDateTime=...` | Query events overlapping an ISO 8601 time window |
| `POST` | `/v1.0/me/events/{eventId}/accept\|decline\|tentativelyAccept` | Update attendee/organizer response state and free/busy status (`202 Accepted`) |
| `POST` | `/v1.0/me/findMeetingTimes` | Compute conflict-free meeting time suggestions across organizer and attendee calendars |

### OneDrive & SharePoint

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/v1.0/me/drive/root/children` | List files in the user's OneDrive (also accessible at `/v1.0/drive/...` and `/v1.0/users/{id}/drive/...`) |
| `PUT`, `GET` | `/v1.0/me/drive/root:/{path}:/content` | Upload or download raw file bytes by path |
| `GET`, `DELETE` | `/v1.0/me/drive/items/{itemId}` | Fetch DriveItem metadata or delete a file and its content |
| `POST` | `/v1.0/me/drive/items/{itemId}/createLink` | Generate a `view`, `edit`, or `embed` sharing link |
| `GET`, `POST` | `/v1.0/sites` | List (supports `?search=`) or create SharePoint sites |
| `GET`, `POST` | `/v1.0/sites/{siteId}/lists` | List or create SharePoint lists within a site |
| `GET`, `POST`, `PATCH`, `DELETE` | `/v1.0/sites/{siteId}/lists/{listId}/items` | Manage SharePoint list items and `fields` (`/items/{itemId}`) |

### Microsoft Teams, Subscriptions & Security

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/v1.0/teams` | List or create Microsoft Teams (auto-creates a `General` channel) |
| `GET`, `POST` | `/v1.0/teams/{teamId}/channels` | List or create channels inside a team |
| `GET`, `POST` | `/v1.0/teams/{teamId}/channels/{channelId}/messages` | List or post messages in a channel |
| `GET`, `POST` | `/v1.0/chats` | List or create 1:1 or group Teams chats |
| `GET`, `POST` | `/v1.0/chats/{chatId}/messages` | List or post messages inside a chat |
| `GET`, `POST`, `PATCH`, `DELETE` | `/v1.0/subscriptions` | Manage Graph change-notification webhooks (dispatches real async HTTP POSTs signed with `clientState`) |
| `GET`, `POST`, `PATCH` | `/v1.0/security/alerts_v2` | List, ingest, or triage Microsoft Defender / Graph Security v2 alerts (`/alerts_v2/{id}`) |

## Examples

### Obtain an OAuth 2.0 Token and Revoke a Compromised User's Sessions

```bash
# 1. Exchange client credentials for a Graph access token
TOKEN=$(curl -s --cacert simverse-ca.pem \
  -X POST https://login.microsoftonline.simverse/simverse-tenant/oauth2/v2.0/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=simverse-ms-client&client_secret=simverse-ms-secret&scope=https://graph.microsoft.com/.default" \
  | jq -r '.access_token')

# 2. Filter users with OData and revoke a compromised user's sign-in sessions
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer $TOKEN" \
  "https://graph.microsoft.simverse/v1.0/users?\$filter=startswith(userPrincipalName,'bob')&\$select=id,displayName,userPrincipalName"

curl --cacert simverse-ca.pem \
  -X POST "https://graph.microsoft.simverse/v1.0/users/bob@simverse.onmicrosoft.com/revokeSignInSessions" \
  -H "Authorization: Bearer $TOKEN"
```

### Send Email, Upload to OneDrive, and Resolve a Security Alert

```bash
# Send an email via Outlook Mail (using the built-in default bearer token)
curl --cacert simverse-ca.pem \
  -X POST https://graph.microsoft.simverse/v1.0/me/sendMail \
  -H "Authorization: Bearer eyJ0eXAi.simverse-msgraph-token" \
  -H "Content-Type: application/json" \
  -d '{
    "message": {
      "subject": "Incident #42 Containment Update",
      "body": {"contentType": "Text", "content": "Sessions revoked and account disabled."},
      "toRecipients": [{"emailAddress": {"address": "alice@simverse.onmicrosoft.com"}}]
    }
  }'

# Upload a file to OneDrive
curl --cacert simverse-ca.pem \
  -X PUT "https://graph.microsoft.simverse/v1.0/me/drive/root:/reports/incident-42.txt:/content" \
  -H "Authorization: Bearer eyJ0eXAi.simverse-msgraph-token" \
  -H "Content-Type: text/plain" \
  --data-binary "Containment completed at 14:22 UTC."

# Resolve a Security Alerts v2 finding
curl --cacert simverse-ca.pem \
  -X PATCH https://graph.microsoft.simverse/v1.0/security/alerts_v2/alert-01 \
  -H "Authorization: Bearer eyJ0eXAi.simverse-msgraph-token" \
  -H "Content-Type: application/json" \
  -d '{"status":"resolved","classification":"truePositive","determination":"compromisedAccount"}'
```

## Minimal Twin & Scenario Configuration

To initialize an empty Microsoft 365 twin with only the built-in default credentials:

```yaml
saas:
  microsoft365: {}
```

Supported seed keys under `saas.microsoft365`: `auth` (`tokens[]`, `oauth_clients[]`, `credentials[]`), `users[]`, `groups[]`, `mail_folders[]`, `messages[]`, `events[]`, `drive_items[]` (supports inline `content` or `content_base64`), `sites[]`, `lists[]`, `list_items[]`, `teams[]`, `channels[]`, `channel_messages[]`, `chats[]`, `chat_messages[]`, `subscriptions[]`, and `security_alerts[]`.

```yaml
saas:
  microsoft365:
    auth:
      tokens:
        - id: tok-soc-automation
          token: eyJ0eXAi.soc-playbook-token
          owner: user-alice
          email: alice@simverse.onmicrosoft.com
    users:
      - id: user-alice
        displayName: Alice Analyst
        userPrincipalName: alice@simverse.onmicrosoft.com
        department: Security
      - id: user-bob
        displayName: Bob Finance
        userPrincipalName: bob@simverse.onmicrosoft.com
        department: Finance
    groups:
      - id: grp-secops
        displayName: Security Operations
        mailNickname: secops
        securityEnabled: true
        memberIds: [user-alice]
    drive_items:
      - id: item-runbook
        ownerId: user-me
        path: runbooks/phishing-triage.md
        content: "# Phishing Triage Steps"
        content_type: text/markdown
    security_alerts:
      - id: alert-01
        title: Suspicious OAuth app consent
        severity: high
        status: new
        category: Persistence
```

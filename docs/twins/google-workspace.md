# Google Workspace SaaS Twin

<span class="sv-pill">Hostnames: `google.simverse`, `oauth2.googleapis.simverse`, `gmail.googleapis.simverse`, `calendar.googleapis.simverse`, `sheets.googleapis.simverse`, `drive.googleapis.simverse`, `docs.googleapis.simverse`, `chat.googleapis.simverse`, `forms.googleapis.simverse`, `admin.googleapis.simverse`</span>

<div class="sv-banner">
The Google Workspace SaaS twin emulates core Google Workspace REST APIs across OAuth 2.0, Gmail, Google Calendar, Google Sheets, Google Drive, Google Docs, Google Chat, Google Forms, and the Admin SDK Directory API. Spreadsheets, documents, and forms automatically stay synchronized with Google Drive metadata.
</div>

Requests are routed automatically by the `Host` header subdomain (for example, `gmail.googleapis.simverse` or `drive.googleapis.simverse`) with port stripping, and all API path prefixes are also served directly on `google.simverse`.

## Authentication

All Google Workspace API endpoints enforce Google's documented OAuth 2.0 Bearer authentication (`Authorization: Bearer <access_token>`). Read (`GET`) endpoints and Sheets `values:batchGet` also accept an API key via `?key=<api_key>` or the `X-Goog-Api-Key` header.

Missing credentials, unsupported `Authorization` schemes, unknown tokens, or revoked tokens return HTTP `401` using the standard Google API JSON error envelope:

```json
{
  "error": {
    "code": 401,
    "message": "Request had invalid authentication credentials.",
    "status": "UNAUTHENTICATED"
  }
}
```

### OAuth 2.0 Token Endpoint

Mint, inspect, and revoke tokens against `https://oauth2.googleapis.simverse`:

- `POST /token`: Supports `client_credentials`, `authorization_code`, `refresh_token`, and `urn:ietf:params:oauth:grant-type:jwt-bearer` (service account JWT assertions). Mints persistent `ya29.*` access tokens and `1//*` refresh tokens.
- `GET /tokeninfo?access_token=...`: Validates an active access token and returns its scopes, audience, expiration, and email claims.
- `POST /revoke`: Revokes an access or refresh token so subsequent API requests fail with `401 UNAUTHENTICATED`.

### Built-in Default Credentials

| Mechanism | Header / Parameter | Built-in Value |
| :--- | :--- | :--- |
| OAuth 2.0 Bearer Token | `Authorization: Bearer <token>` | `ya29.simverse-google-token` |
| API Key (read endpoints) | `?key=<key>` or `X-Goog-Api-Key` | `AIzaSySimverseGoogleApiKey` |
| OAuth 2.0 Client | `client_id` / `client_secret` (body or Basic) | `simverse-google-client` / `simverse-google-secret` |

Additional credentials can be seeded under `saas.google_workspace` using `tokens`, `api_keys`, `oauth_clients`, `credentials`, or an `auth` block.

## Supported Endpoints

### OAuth 2.0 (`oauth2.googleapis.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/token` | Exchange client credentials, authorization code, refresh token, or JWT assertion for `ya29.*` access tokens |
| `POST`, `GET` | `/revoke` | Revoke an access or refresh token (`token` param) |
| `GET`, `POST` | `/tokeninfo` | Inspect metadata and scopes for an active `access_token` |

### Gmail (`gmail.googleapis.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/gmail/v1/users/{userId}/messages` | List/search messages (`q` supports `from:`, `to:`, `subject:`, `is:unread`, `label:`, plain text; `labelIds`, `includeSpamTrash`) or insert a message |
| `POST` | `/gmail/v1/users/{userId}/messages/send` | Send an RFC 2822 base64url `raw` message or structured JSON message; stores message and thread with `SENT`/`INBOX` labels |
| `GET`, `DELETE` | `/gmail/v1/users/{userId}/messages/{id}` | Fetch (`?format=full\|minimal\|raw`) or permanently delete a message |
| `POST` | `/gmail/v1/users/{userId}/messages/{id}/modify` | Add or remove label IDs (`addLabelIds`, `removeLabelIds`) |
| `POST` | `/gmail/v1/users/{userId}/messages/{id}/trash` | Move a message to `TRASH` (removes `INBOX`; `/untrash` restores it) |
| `GET` | `/gmail/v1/users/{userId}/threads` | List conversation threads matching optional `q` and `labelIds` filters |
| `GET`, `DELETE` | `/gmail/v1/users/{userId}/threads/{id}` | Fetch all messages in a thread or delete the thread |
| `GET`, `POST` | `/gmail/v1/users/{userId}/drafts` | List or create draft messages |
| `POST` | `/gmail/v1/users/{userId}/drafts/send` | Send an existing draft and convert it into a `SENT` message |
| `GET`, `POST`, `DELETE` | `/gmail/v1/users/{userId}/labels` & `/labels/{id}` | List system and custom labels with message counts, create custom labels, or delete user labels |

### Google Calendar (`calendar.googleapis.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/calendar/v3/users/me/calendarList` | List user calendars (includes built-in `primary` calendar) |
| `GET`, `POST` | `/calendar/v3/calendars` | List or create secondary calendars |
| `GET`, `POST` | `/calendar/v3/calendars/{calendarId}/events` | List events (`timeMin`, `timeMax`, `q`, `showDeleted`) or create events with attendees |
| `GET`, `PATCH`, `PUT`, `DELETE` | `/calendar/v3/calendars/{calendarId}/events/{eventId}` | Inspect, update (including attendee `responseStatus`), replace, or delete an event |
| `POST` | `/calendar/v3/freeBusy` | Compute overlapping busy intervals across requested calendar IDs |

### Google Sheets (`sheets.googleapis.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/v4/spreadsheets` | Create a spreadsheet and register its file metadata in Google Drive |
| `GET` | `/v4/spreadsheets/{id}` | Fetch spreadsheet metadata and sheet tabs |
| `GET`, `PUT` | `/v4/spreadsheets/{id}/values/{range}` | Read or write cell ranges using A1 notation (e.g., `Sheet1!A1:C10` or `Sheet1`) |
| `POST` | `/v4/spreadsheets/{id}/values/{range}:append` | Append rows immediately after the last populated row |
| `POST` | `/v4/spreadsheets/{id}/values/{range}:clear` | Clear cell values within an A1 range |
| `GET`, `POST` | `/v4/spreadsheets/{id}/values:batchGet` | Read multiple A1 ranges in a single request |
| `POST` | `/v4/spreadsheets/{id}:batchUpdate` | Execute structural requests (`addSheet`, `deleteSheet`, `updateSpreadsheetProperties`) |

### Google Drive (`drive.googleapis.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/drive/v3/files` & `/upload/drive/v3/files` | Search/list files (`q` supports `name contains`, `mimeType =`, `'folderId' in parents`, `trashed = false`) or upload metadata/media/multipart files |
| `GET`, `PATCH`, `DELETE` | `/drive/v3/files/{fileId}` | Fetch metadata or raw bytes (`?alt=media`), update metadata/parents/trash state, or delete files (propagates renames/deletes to synced Sheets & Docs) |
| `GET`, `POST`, `DELETE` | `/drive/v3/files/{fileId}/permissions` & `/{permId}` | List, grant, or revoke file sharing permissions |
| `GET`, `POST`, `DELETE` | `/drive/v3/files/{fileId}/comments` & `/{commentId}` | List, add, or delete file comments |

### Google Docs, Chat, Forms & Admin Directory

| Service | Method | Path | Behavior |
| :--- | :--- | :--- | :--- |
| **Docs** | `POST`, `GET` | `/v1/documents` & `/v1/documents/{id}` | Create a document (synced to Drive) or inspect structured body paragraphs |
| **Docs** | `POST` | `/v1/documents/{id}:batchUpdate` | Apply `insertText`, `replaceAllText`, and `deleteContentRange` template edits |
| **Chat** | `GET`, `POST` | `/v1/spaces` | List or create Chat spaces |
| **Chat** | `GET`, `POST` | `/v1/spaces/{space}/messages` | List or post messages inside a Chat space |
| **Forms** | `POST`, `GET` | `/v1/forms` & `/v1/forms/{id}` | Create a form (synced to Drive) or retrieve form schema |
| **Forms** | `GET`, `POST` | `/v1/forms/{id}/responses` | List or record form responses |
| **Admin** | `GET`, `POST` | `/admin/directory/v1/users` | List (`domain`, `query`) or create Workspace users |
| **Admin** | `GET`, `PUT`, `DELETE` | `/admin/directory/v1/users/{userKey}` | Fetch by ID/email/alias, suspend/unsuspend, or delete a user |
| **Admin** | `GET`, `POST` | `/admin/directory/v1/groups` | List (`domain`, `userKey`) or create Workspace groups |
| **Admin** | `GET`, `POST`, `DELETE` | `/admin/directory/v1/groups/{groupKey}/members` & `/{memberKey}` | List, add, or remove group members |

## Example Workflows

### Mint an OAuth 2.0 Token and Send a Gmail Message

```bash
# 1. Exchange OAuth 2.0 client credentials for a Bearer access token
TOKEN=$(curl -s --cacert simverse-ca.pem -X POST https://oauth2.googleapis.simverse/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=simverse-google-client&client_secret=simverse-google-secret" \
  | jq -r '.access_token')

# 2. Send a message via Gmail
curl --cacert simverse-ca.pem -X POST https://gmail.googleapis.simverse/gmail/v1/users/me/messages/send \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"to":"secops@acme.simverse","subject":"Incident 402","body":"Containment complete."}'
```

### Create a Sheet, Append Rows, and Verify Drive Sync

```bash
# Create a spreadsheet using the built-in default Bearer token
SHEET_ID=$(curl -s --cacert simverse-ca.pem -X POST https://sheets.googleapis.simverse/v4/spreadsheets \
  -H "Authorization: Bearer ya29.simverse-google-token" \
  -H "Content-Type: application/json" \
  -d '{"properties":{"title":"Incident Tracker"}}' | jq -r '.spreadsheetId')

# Append a row to Sheet1
curl --cacert simverse-ca.pem -X POST \
  "https://sheets.googleapis.simverse/v4/spreadsheets/${SHEET_ID}/values/Sheet1!A1:C1:append" \
  -H "Authorization: Bearer ya29.simverse-google-token" \
  -H "Content-Type: application/json" \
  -d '{"values":[["INC-402","High","Mitigated"]]}'

# Confirm the spreadsheet is indexed in Drive (read endpoint also accepts ?key=)
curl --cacert simverse-ca.pem \
  "https://drive.googleapis.simverse/drive/v3/files?q=mimeType+%3D+%27application/vnd.google-apps.spreadsheet%27&key=AIzaSySimverseGoogleApiKey"
```

### Suspend a Compromised User in Admin Directory

```bash
curl --cacert simverse-ca.pem -X PUT \
  https://admin.googleapis.simverse/admin/directory/v1/users/contractor@acme.simverse \
  -H "Authorization: Bearer ya29.simverse-google-token" \
  -H "Content-Type: application/json" \
  -d '{"suspended":true,"suspensionReason":"COMPROMISED_CREDENTIALS"}'
```

## Minimal Twin & Scenario Configuration

To initialize an empty Google Workspace instance with built-in default credentials, Gmail system labels, and the `primary` calendar:

```yaml
saas:
  google_workspace: {}
```

Supported seed keys under `saas.google_workspace`: `tokens[]`, `api_keys[]`, `oauth_clients[]`, `gmail_labels[]`, `gmail_messages[]`, `gmail_drafts[]`, `calendars[]`, `events[]`, `drive_files[]`, `spreadsheets[]`, `documents[]`, `chat_spaces[]`, `chat_messages[]`, `forms[]`, `form_responses[]`, `users[]`, and `groups[]`.

```yaml
saas:
  google_workspace:
    tokens:
      - token: ya29.scenario-automation-token
        owner: secops-bot@acme.simverse
        email: secops-bot@acme.simverse
    gmail_messages:
      - id: msg-phish-1
        from: billing@external-lookalike.example
        to: finance@acme.simverse
        subject: "Urgent Wire Verification"
        body: "Please review the attached invoice."
        labelIds: [INBOX, UNREAD]
    events:
      - id: evt-standup
        calendar_id: primary
        summary: "Security Triage"
        start:
          dateTime: "2026-06-01T14:00:00Z"
        end:
          dateTime: "2026-06-01T14:30:00Z"
    spreadsheets:
      - id: ss-inventory
        title: "Production Assets"
        values:
          Sheet1:
            - ["Hostname", "Owner"]
            - ["payments-api", "platform-team"]
    documents:
      - id: doc-template
        title: "Incident Comms Template"
        content: "Customer notice for {{customer_name}}"
    users:
      - primaryEmail: contractor@acme.simverse
        name:
          givenName: Casey
          familyName: Contractor
        suspended: false
    groups:
      - email: secops@acme.simverse
        name: "Security Operations"
        members:
          - email: contractor@acme.simverse
            role: MEMBER
```

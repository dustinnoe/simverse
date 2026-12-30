# Box SaaS Twin

<span class="sv-pill">Hostnames: `box.simverse`, `api.box.simverse`, `upload.box.simverse`</span>

The Box SaaS twin emulates the Box Content API v2.0 across `api.box.simverse`, `upload.box.simverse`, and `box.simverse`—covering OAuth 2.0 token issuance and revocation, user directory lookups, hierarchical folder trees rooted at folder `"0"`, multipart and JSON file uploads/downloads with SHA-1 digests and shared links, item collaborations, review/completion tasks and task assignments, full-text search, and signed Webhook v2 delivery.

## Authentication

All `/2.0/*` endpoints require a Box Developer Token or OAuth 2.0 access token in the `Authorization` header:

- `Authorization: Bearer <access_token>` — accepts the built-in access token, any seeded token, or an access token minted through `POST /oauth2/token`. Missing, malformed, unknown, expired, or revoked tokens return HTTP `401` with Box's JSON error envelope:
  ```json
  {
    "type": "error",
    "status": 401,
    "code": "unauthorized",
    "message": "Unauthorized: invalid, expired, or missing Bearer access token",
    "request_id": "req_..."
  }
  ```

The OAuth 2.0 token endpoint (`POST /oauth2/token`) accepts form-encoded or JSON payloads (with `client_id`/`client_secret` in the body or via HTTP Basic Auth) and supports `authorization_code`, `refresh_token`, `client_credentials`, and `urn:ietf:params:oauth:grant-type:jwt-bearer` grants. Calling `POST /oauth2/revoke` permanently invalidates the specified token until `Reset`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Bearer Access Token | `simverse_box_access_token` | `Authorization: Bearer simverse_box_access_token` |
| OAuth 2.0 Client | `simverse-box-client` / `simverse-box-secret` | Form/JSON `client_id`/`client_secret` or HTTP Basic on `POST /oauth2/token` |
| Webhook Primary Key | `simverse-box-webhook-primary-key` | Default HMAC-SHA256 signing key for `box-signature-primary` |

Additional tokens and OAuth clients can be seeded under `saas.box.tokens`, `saas.box.oauth_clients`, `saas.box.credentials`, or `saas.box.auth`.

## Supported Endpoints

### OAuth 2.0

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth2/token` | Exchange `authorization_code`, `refresh_token`, `client_credentials`, or `urn:ietf:params:oauth:grant-type:jwt-bearer` for an access token (`box_at_*`) and refresh token (`box_rt_*`) |
| `POST` | `/oauth2/revoke` | Revoke an access or refresh token (`token`, optional `client_id`/`client_secret`); returns `200` on success |

### Users

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/2.0/users/me` | Return the authenticated Box user profile with live `space_used` |
| `GET` | `/2.0/users` | List enterprise users; supports `?filter_term=`, `?limit=`, and `?offset=` |
| `GET` | `/2.0/users/{id}` | Retrieve a single user by ID (`404` if not found) |

### Folders

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/2.0/folders/{id}` | Retrieve folder metadata, `path_collection`, and paginated `item_collection` (root folder `"0"` exists by default) |
| `POST` | `/2.0/folders` | Create a subfolder under `parent.id` (`409` `item_name_in_use` on collision); triggers `FOLDER.CREATED` |
| `PUT` | `/2.0/folders/{id}` | Rename, move `parent.id`, update `description`/`tags`, or create/update/clear `shared_link` (`null` removes it) |
| `DELETE` | `/2.0/folders/{id}` | Delete an empty folder (`400` `folder_not_empty` if non-empty unless `?recursive=true`); triggers `FOLDER.DELETED` |
| `GET` | `/2.0/folders/{id}/items` | List direct child folders and files with `?limit=`, `?offset=`, `?sort=`, and `?direction=` |
| `GET` | `/2.0/folders/{id}/collaborations` | List collaborations attached to folder `{id}` |

### Files

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/2.0/files/content` | Upload a file via `multipart/form-data` (`attributes` JSON + `file` part) or JSON fallback (`name`, `parent`, `content`/`content_base64`); returns `201` `{"total_count":1,"entries":[...]}` and triggers `FILE.UPLOADED` |
| `GET` | `/2.0/files/{id}` | Retrieve file metadata, `sha1`, `file_version`, `path_collection`, and `shared_link` |
| `PUT` | `/2.0/files/{id}` | Rename, move `parent.id`, update `description`/`tags`/`lock`, or set/clear `shared_link` |
| `DELETE` | `/2.0/files/{id}` | Delete a file, its content bytes, and associated collaborations/tasks; triggers `FILE.DELETED` |
| `GET` | `/2.0/files/{id}/content` | Download the raw stored file bytes with `Content-Disposition` and `ETag`; triggers `FILE.DOWNLOADED` |
| `POST` | `/2.0/files/{id}/content` | Upload a new version of an existing file (increments `version_number` and updates `sha1`) |
| `GET` | `/2.0/files/{id}/tasks` | List tasks and their `task_assignment_collection` attached to file `{id}` |
| `GET` | `/2.0/files/{id}/collaborations` | List collaborations attached to file `{id}` |

### Collaborations & Tasks

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/2.0/collaborations` | List collaborations (`?status=pending\|accepted\|rejected`) or create a collaboration on a file or folder |
| `GET`, `PUT`, `DELETE` | `/2.0/collaborations/{id}` | Inspect, update `role`/`status`, or remove a collaboration |
| `POST` | `/2.0/tasks` | Create a `review` or `complete` task on a file (`all_assignees` or `any_assignee` completion rule) |
| `GET`, `PUT`, `DELETE` | `/2.0/tasks/{id}` | Inspect, update, or delete a task |
| `GET` | `/2.0/tasks/{id}/assignments` | List assignments belonging to task `{id}` |
| `POST` | `/2.0/task_assignments` | Assign a task to a user by `assign_to.id` or `assign_to.login` |
| `GET`, `PUT`, `DELETE` | `/2.0/task_assignments/{id}` | Inspect, delete, or resolve an assignment (`resolution_state`: `approved`, `rejected`, `completed`, `incomplete`), automatically updating parent task `is_completed` |

### Search & Webhooks

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/2.0/search` | Search folders and files by `?query=` across names, descriptions, tags, and text content; supports `?type=`, `?ancestor_folder_ids=`, `?file_extensions=`, `?content_types=`, `?limit=`, and `?offset=` |
| `GET`, `POST` | `/2.0/webhooks` | List or register Webhook v2 subscriptions targeting a file or folder with `triggers` (e.g., `FILE.UPLOADED`, `FILE.DELETED`) |
| `GET`, `PUT`, `DELETE` | `/2.0/webhooks/{id}` | Inspect, update, or delete a webhook |

### Outbound Webhook Signing

When a matching event fires on a webhook's target file or inside its target folder hierarchy, the twin sends an asynchronous HTTP `POST` containing a Box `webhook_event` JSON payload with these headers:

- `box-delivery-id`: unique delivery UUID
- `box-delivery-timestamp`: RFC3339 delivery timestamp
- `box-signature-version`: `1`
- `box-signature-algorithm`: `HmacSHA256`
- `box-signature-primary`: `base64(HMAC-SHA256(primary_key, body + box-delivery-timestamp))`

## Examples

```bash
# Inspect the current authenticated user
curl --cacert simverse-ca.pem https://api.box.simverse/2.0/users/me \
  -H "Authorization: Bearer simverse_box_access_token"

# Exchange OAuth 2.0 client credentials for a fresh access token
curl --cacert simverse-ca.pem -X POST https://api.box.simverse/oauth2/token \
  -d "grant_type=client_credentials&client_id=simverse-box-client&client_secret=simverse-box-secret"

# Create a folder inside root folder "0"
curl --cacert simverse-ca.pem -X POST https://api.box.simverse/2.0/folders \
  -H "Authorization: Bearer simverse_box_access_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Security-Reviews","parent":{"id":"0"}}'

# Upload a file using Box multipart/form-data on upload.box.simverse
curl --cacert simverse-ca.pem -X POST https://upload.box.simverse/2.0/files/content \
  -H "Authorization: Bearer simverse_box_access_token" \
  -F 'attributes={"name":"q4-audit.txt","parent":{"id":"0"}}' \
  -F 'file=@q4-audit.txt'

# Download raw file bytes
curl --cacert simverse-ca.pem https://api.box.simverse/2.0/files/400100/content \
  -H "Authorization: Bearer simverse_box_access_token"

# Search across files and folders
curl --cacert simverse-ca.pem "https://api.box.simverse/2.0/search?query=audit&type=file" \
  -H "Authorization: Bearer simverse_box_access_token"

# Revoke an access token
curl --cacert simverse-ca.pem -X POST https://api.box.simverse/oauth2/revoke \
  -d "client_id=simverse-box-client&client_secret=simverse-box-secret&token=simverse_box_access_token"
```

## Minimal Twin & Scenario Configuration

To start with an empty Box account (root folder `"0"` and built-in default credentials):

```yaml
saas:
  box: {}
```

Supported seed keys under `saas.box`: `auth` / `tokens` / `oauth_clients` / `credentials`, `webhook_primary_key`, `users[]`, `folders[]` (`id`, `name`, `parent_id`, `description`, `tags[]`, `shared_link`), `files[]` (`id`, `name`, `parent_id`, `content` or `content_base64`, `description`, `tags[]`, `shared_link`), `collaborations[]`, `tasks[]` (with optional inline `assignments[]`), `task_assignments[]`, and `webhooks[]`.

```yaml
saas:
  box:
    webhook_primary_key: whsec_box_primary
    tokens:
      - id: tok-secops
        owner: "200100"
        email: alice@acme.simverse
        token: box_dev_alice_token
    users:
      - id: "200100"
        name: Alice Analyst
        login: alice@acme.simverse
        role: coadmin
    folders:
      - id: "300100"
        name: Board-Documents
        parent_id: "0"
    files:
      - id: "400100"
        name: q4-financials.csv
        parent_id: "300100"
        content: "quarter,arr\nQ4,12500000\n"
    collaborations:
      - id: "500100"
        item_type: folder
        item_id: "300100"
        login: alice@acme.simverse
        role: co-owner
    tasks:
      - id: "600100"
        file_id: "400100"
        action: review
        message: "Confirm Q4 figures before release"
        assignments:
          - id: "700100"
            user_id: "200100"
            resolution_state: incomplete
    webhooks:
      - id: "800100"
        target_type: folder
        target_id: "300100"
        address: https://collector.simverse/box-webhook
        triggers: [FILE.UPLOADED, FILE.DELETED, FILE.DOWNLOADED]
```

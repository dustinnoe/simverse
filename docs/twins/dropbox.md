# Dropbox SaaS Twin

<span class="sv-pill">Hostnames: `dropbox.simverse`, `api.dropboxapi.simverse`, `content.dropboxapi.simverse`</span>

The Dropbox SaaS twin emulates the Dropbox HTTP API v2 across RPC endpoints (`api.dropboxapi.simverse`), content upload/download endpoints (`content.dropboxapi.simverse`), and web/OAuth endpoints (`dropbox.simverse`)—covering OAuth 2.0 token exchange and revocation, account and storage quota inspection, hierarchical file and folder operations with cursor pagination, binary uploads and downloads using `Dropbox-API-Arg` / `Dropbox-API-Result` headers, shared link lifecycle management, and HMAC-signed outbound webhooks.

## Authentication

All `/2/*` RPC and content endpoints require OAuth 2.0 Bearer authentication:

- `Authorization: Bearer <access_token>` — accepts the built-in access token, any seeded token, or an access token minted via `POST /oauth2/token`. Missing, malformed, unknown, expired, or revoked tokens return HTTP `401` with Dropbox's error envelope:
  ```json
  {"error_summary":"invalid_access_token/","error":{".tag":"invalid_access_token"}}
  ```

The OAuth 2.0 token endpoint (`POST /oauth2/token`) authenticates the application using HTTP Basic Auth (`Authorization: Basic base64(client_id:client_secret)`) or form/JSON `client_id` and `client_secret` parameters, and supports `authorization_code`, `refresh_token`, and `client_credentials` grants. Calling `POST /2/auth/token/revoke` with a valid Bearer token permanently revokes that token (until `Reset`).

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Bearer Access Token | `sl.simverse_dropbox_access_token` | `Authorization: Bearer sl.simverse_dropbox_access_token` |
| OAuth 2.0 Client | `simverse-dropbox-client` / `simverse-dropbox-secret` | HTTP Basic or form `client_id`/`client_secret` on `POST /oauth2/token` |

Additional tokens and OAuth clients can be seeded under `saas.dropbox.tokens`, `saas.dropbox.oauth_clients`, `saas.dropbox.credentials`, or `saas.dropbox.auth`.

## Supported Endpoints

### OAuth 2.0 & Auth

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth2/token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for a short-lived `sl.*` access token, `refresh_token`, `uid`, and `account_id` |
| `POST` | `/2/auth/token/revoke` | Revoke the Bearer access token presented in `Authorization` (returns `200` with `null`) |

### Users RPC (`api.dropboxapi.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/2/users/get_current_account` | Return the active `FullAccount` profile (`account_id`, `name`, `email`, `account_type`, `root_info`) |
| `POST` | `/2/users/get_space_usage` | Return live storage consumption (`used` summed across stored files) and quota (`allocation.allocated`) |

### Files RPC (`api.dropboxapi.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/2/files/create_folder_v2` | Create a folder (auto-creating intermediate parent folders); supports `autorename` and returns `409` `path/conflict/*` on collision |
| `POST` | `/2/files/list_folder` | List entries in root (`""`) or a folder path/ID; supports `recursive` and `limit`, returning `entries`, `cursor`, and `has_more` |
| `POST` | `/2/files/list_folder/continue` | Continue paginated listings and retrieve incremental file changes since the prior cursor (`409` `reset/` on unknown cursor) |
| `POST` | `/2/files/get_metadata` | Retrieve `FileMetadata` or `FolderMetadata` by case-insensitive path or `id:...` (`409` `path/not_found/` if absent) |
| `POST` | `/2/files/move_v2` | Move or rename a file or folder tree (relocating descendants and updating shared link paths); supports `autorename` |
| `POST` | `/2/files/copy_v2` | Copy a file (including binary blob) or folder tree with new IDs and revisions; supports `autorename` |
| `POST` | `/2/files/delete_v2` | Delete a file or recursively delete a folder and all descendant entries/blobs (`409` `path_lookup/not_found/` if absent) |
| `POST` | `/2/files/search_v2` | Search files and folders by name, path, and text content with `options.path`, `filename_only`, `file_extensions`, and `max_results` |
| `POST` | `/2/files/search/continue_v2` | Fetch subsequent pages of results from a `search_v2` cursor |

### Files Content (`content.dropboxapi.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/2/files/upload` | Read JSON arguments (`path`, `mode`: `add`/`overwrite`/`update`, `autorename`, `client_modified`) from the `Dropbox-API-Arg` header (or `?arg=`), persist raw body bytes, compute `content_hash`, and return `FileMetadata` JSON |
| `POST`, `GET` | `/2/files/download` | Read `{"path":"..."}` from `Dropbox-API-Arg` (or `?arg=`), emit `FileMetadata` JSON in the `Dropbox-API-Result` response header, and stream raw file bytes in the body |

### Sharing RPC (`api.dropboxapi.simverse`)

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/2/sharing/create_shared_link_with_settings` | Create a shared link for a file or folder (`409` `shared_link_already_exists/` if a link already exists for that target) |
| `POST` | `/2/sharing/list_shared_links` | List all shared links or filter by `path` / `id:...` |
| `POST` | `/2/sharing/revoke_shared_link` | Revoke an active shared link by `url` (`409` `shared_link_not_found/` if unknown) |

### Outbound Webhooks

Seeded webhooks under `saas.dropbox.webhooks` receive asynchronous HTTP `POST` notifications whenever files or folders are created, uploaded, moved, copied, or deleted. Each notification body follows Dropbox's webhook schema (`{"list_folder":{"accounts":[...]},"delta":{"users":[...]}}`) and is signed with `X-Dropbox-Signature` containing the lowercase hex HMAC-SHA256 digest computed with the webhook's `secret` (or `app_secret`).

## Examples

```bash
# Inspect the current account
curl --cacert simverse-ca.pem -X POST https://api.dropboxapi.simverse/2/users/get_current_account \
  -H "Authorization: Bearer sl.simverse_dropbox_access_token"

# Exchange an OAuth 2.0 authorization code for a fresh access token
curl --cacert simverse-ca.pem -X POST https://api.dropboxapi.simverse/oauth2/token \
  -u "simverse-dropbox-client:simverse-dropbox-secret" \
  -d "grant_type=authorization_code&code=auth_code_42"

# Upload raw file bytes with Dropbox-API-Arg metadata
curl --cacert simverse-ca.pem -X POST https://content.dropboxapi.simverse/2/files/upload \
  -H "Authorization: Bearer sl.simverse_dropbox_access_token" \
  -H "Content-Type: application/octet-stream" \
  -H 'Dropbox-API-Arg: {"path":"/Reports/q4-summary.txt","mode":"add","autorename":true}' \
  --data-binary "Q4 security review complete."

# Download file bytes and inspect Dropbox-API-Result response header
curl --cacert simverse-ca.pem -D - -X POST https://content.dropboxapi.simverse/2/files/download \
  -H "Authorization: Bearer sl.simverse_dropbox_access_token" \
  -H 'Dropbox-API-Arg: {"path":"/Reports/q4-summary.txt"}'

# Create a shared link for the uploaded file
curl --cacert simverse-ca.pem -X POST https://api.dropboxapi.simverse/2/sharing/create_shared_link_with_settings \
  -H "Authorization: Bearer sl.simverse_dropbox_access_token" \
  -H "Content-Type: application/json" \
  -d '{"path":"/Reports/q4-summary.txt","settings":{"requested_visibility":"public"}}'

# Revoke an access token
curl --cacert simverse-ca.pem -X POST https://api.dropboxapi.simverse/2/auth/token/revoke \
  -H "Authorization: Bearer sl.simverse_dropbox_access_token"
```

## Minimal Twin & Scenario Configuration

To start with an empty Dropbox account using the built-in default credentials:

```yaml
saas:
  dropbox: {}
```

Supported seed keys under `saas.dropbox`: `auth` / `tokens` / `oauth_clients` / `credentials`, `account`, `space_allocation`, `folders[]` (`path`, `id`), `files[]` (`path`, `content` or `content_base64`, `id`, `rev`, `client_modified`, `server_modified`), `shared_links[]` (`path`, `url`, `visibility`), and `webhooks[]` (`id`, `url`, `secret` / `app_secret`, `events[]`, `active`).

```yaml
saas:
  dropbox:
    tokens:
      - id: tok-exfil-test
        owner: contractor-sync
        token: sl.contractor_sync_token
    account:
      account_id: dbid:ACME_FINANCE_01
      email: finance@acme.simverse
      name:
        given_name: Finance
        surname: Team
        display_name: Finance Team
    space_allocation: 10737418240
    folders:
      - path: /Finance/Board-Decks
    files:
      - path: /Finance/Board-Decks/q4-forecast.csv
        content: "quarter,revenue\nQ4,4200000\n"
    shared_links:
      - path: /Finance/Board-Decks/q4-forecast.csv
        visibility: public
    webhooks:
      - id: wh-dlp-monitor
        url: https://collector.simverse/dropbox-events
        secret: whsec_dropbox_dlp
        events: ["*"]
```

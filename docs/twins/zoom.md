# Zoom SaaS Twin

<span class="sv-pill">Hostnames: `zoom.simverse`, `api.zoom.simverse`</span>

The Zoom SaaS twin emulates the Zoom REST API v2 (`https://api.zoom.simverse/v2/*`) and OAuth 2.0 / Server-to-Server OAuth token endpoints (`https://zoom.simverse/oauth/*`)—covering user lifecycle management, meetings, status transitions (`end` / `recover`), meeting registrants and approval workflows, cloud recordings, webinars, and outbound HMAC-SHA256 signed webhooks.

## Authentication

All `/v2/*` endpoints require an OAuth 2.0 Bearer token in the `Authorization` header:

```text
Authorization: Bearer <oauth_access_token>
```

Requests missing the header, using an unsupported scheme (such as `Basic` or `Token`), or presenting an unknown, expired, or revoked token receive HTTP `401 Unauthorized` with Zoom's standard error envelope:

```json
{"code":124,"message":"Invalid access token."}
```

### OAuth 2.0 & Server-to-Server OAuth

The token endpoint at `POST /oauth/token` authenticates the OAuth client via HTTP Basic Auth (`Authorization: Basic base64(client_id:client_secret)`) or request parameters (`client_id` and `client_secret`) and supports four grant types:

- `account_credentials` (Zoom Server-to-Server OAuth): requires `account_id` in query parameters or form/JSON body.
- `authorization_code`: requires `code`.
- `refresh_token`: exchanges a previously minted `refresh_token` for a fresh access token.
- `client_credentials`: mints a service access token for a valid OAuth client.

Tokens can be revoked via `POST /oauth/revoke` (passing `token` in query parameters or form/JSON body, with optional HTTP Basic client authentication).

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Bearer Access Token | `eyJhbGci.simverse_zoom_access_token` | `Authorization: Bearer eyJhbGci.simverse_zoom_access_token` |
| OAuth Client ID | `simverse-zoom-client` | `POST /oauth/token` (HTTP Basic username or `client_id`) |
| OAuth Client Secret | `simverse-zoom-secret` | `POST /oauth/token` (HTTP Basic password or `client_secret`) |
| Default Account ID | `simverse-zoom-account` | `account_id` for `grant_type=account_credentials` |

Additional tokens and OAuth clients can be seeded under `saas.zoom.tokens`, `saas.zoom.oauth_clients`, or `saas.zoom.auth`.

## Supported Endpoints

List endpoints return Zoom's pagination metadata (`page_count`, `page_number`, `page_size`, `total_records`, `next_page_token`) and accept `?page_size=`, `?page_number=`, and `?next_page_token=`.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth/token` | Mint Bearer access tokens via `account_credentials`, `authorization_code`, `refresh_token`, or `client_credentials` |
| `POST` | `/oauth/revoke` | Revoke an access or refresh token (`{"status":"success"}`) |
| `GET`, `POST` | `/v2/users` | List users (supports `?status=active\|inactive\|pending`, `?role_id=`) or create a user (`user_info`) |
| `GET`, `PATCH`, `DELETE` | `/v2/users/{userId}` | Inspect, update (`204`), or delete (`204`) a user; accepts `me`, user ID, or email |
| `GET`, `POST` | `/v2/users/{userId}/meetings` | List meetings (`?type=scheduled\|live\|upcoming\|previous_meetings`) or create a meeting with realistic numeric ID, `join_url`, `start_url`, and passcode |
| `GET`, `PATCH`, `DELETE` | `/v2/meetings/{meetingId}` | Inspect, update (`204`), or delete (`204`, soft-deleted for recovery) a meeting |
| `PUT` | `/v2/meetings/{meetingId}/status` | Transition meeting state (`{"action":"end"}` fires `meeting.ended`; `{"action":"recover"}` restores deleted or ended meetings) |
| `GET`, `POST` | `/v2/meetings/{meetingId}/registrants` | List registrants (`?status=approved\|pending\|denied`) or register an attendee |
| `PUT` | `/v2/meetings/{meetingId}/registrants/status` | Batch update registrant status (`approve`, `deny`, or `cancel`) |
| `GET`, `DELETE` | `/v2/meetings/{meetingId}/registrants/{registrantId}` | Inspect or remove a single registrant |
| `GET` | `/v2/users/{userId}/recordings` | List cloud recordings for a user (`?from=YYYY-MM-DD`, `?to=YYYY-MM-DD`, `?trash=true`) |
| `GET`, `DELETE` | `/v2/meetings/{meetingId}/recordings` | Fetch cloud recording files or trash/delete (`?action=trash\|delete`) |
| `DELETE` | `/v2/meetings/{meetingId}/recordings/{recordingId}` | Delete an individual cloud recording file |
| `GET`, `POST` | `/v2/users/{userId}/webinars` | List or create webinars for a host |
| `GET`, `PATCH`, `DELETE` | `/v2/webinars/{webinarId}` | Inspect, update (`204`), or delete (`204`) a webinar |
| `PUT` | `/v2/webinars/{webinarId}/status` | End a webinar (`{"action":"end"}`) and fire `webinar.ended` |
| `GET`, `POST` | `/v2/webhooks` | List or register outbound webhook event subscriptions |
| `DELETE` | `/v2/webhooks/{webhookId}` | Delete a webhook subscription |
| `GET` | `/v2/webhooks/deliveries` | Inspect recorded outbound webhook delivery attempts |

!!! info "Zoom Webhook Signatures"
    Outbound webhook events (such as `meeting.ended`, `meeting.created`, `meeting.registration_approved`, `recording.completed`, and `webinar.created`) are signed using Zoom's `v0` HMAC-SHA256 scheme:

    - `x-zm-request-timestamp`: Unix epoch seconds string
    - `x-zm-signature`: `v0=<lowercase_hex_hmac_sha256(secret_token, "v0:" + timestamp + ":" + raw_body)>`

    When a meeting configured with `settings.auto_recording: "cloud"` is ended via `PUT /v2/meetings/{meetingId}/status`, the twin also generates a cloud recording and dispatches `recording.completed`.

## Examples

```bash
# Mint a Server-to-Server OAuth access token
curl --cacert simverse-ca.pem -X POST \
  -u "simverse-zoom-client:simverse-zoom-secret" \
  "https://zoom.simverse/oauth/token?grant_type=account_credentials&account_id=simverse-zoom-account"

# Inspect the authenticated user ("me")
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer eyJhbGci.simverse_zoom_access_token" \
  https://api.zoom.simverse/v2/users/me

# Schedule a meeting with cloud auto-recording and manual registration approval
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer eyJhbGci.simverse_zoom_access_token" \
  -H "Content-Type: application/json" \
  -d '{
    "topic": "Incident Bridge #42",
    "type": 2,
    "duration": 60,
    "settings": {
      "waiting_room": true,
      "approval_type": 1,
      "auto_recording": "cloud"
    }
  }' \
  https://api.zoom.simverse/v2/users/me/meetings

# End a meeting (triggers meeting.ended webhook)
curl --cacert simverse-ca.pem -X PUT \
  -H "Authorization: Bearer eyJhbGci.simverse_zoom_access_token" \
  -H "Content-Type: application/json" \
  -d '{"action":"end"}' \
  https://api.zoom.simverse/v2/meetings/81234567890/status

# Revoke an OAuth access token
curl --cacert simverse-ca.pem -X POST \
  -u "simverse-zoom-client:simverse-zoom-secret" \
  "https://zoom.simverse/oauth/revoke?token=eyJhbGci.simverse_zoom_access_token"
```

## Minimal Twin & Scenario Configuration

To start with an empty Zoom twin using only the default admin user (`usr_simverse_zoom_01`) and built-in credentials:

```yaml
saas:
  zoom: {}
```

Supported seed keys under `saas.zoom`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `meetings[]` (with optional nested `registrants[]` and `recording_files[]`), `registrants[]`, `recordings[]`, `webinars[]`, and `webhooks[]`.

```yaml
saas:
  zoom:
    auth:
      tokens:
        - id: tok-secops
          owner: usr_alice
          email: alice@acme.simverse
          token: eyJhbGci.secops_zoom_token
      oauth_clients:
        - client_id: acme-zoom-s2s
          client_secret: acme-zoom-secret
          account_id: acme-zoom-account
          owner: usr_alice
    users:
      - id: usr_alice
        first_name: Alice
        last_name: Chen
        email: alice@acme.simverse
        dept: Security
    meetings:
      - id: 81234567890
        host_id: usr_alice
        topic: P1 Incident War Room
        duration: 60
        settings:
          waiting_room: true
          auto_recording: cloud
        registrants:
          - id: reg_01
            email: oncall@acme.simverse
            first_name: Dana
            last_name: Kim
    recordings:
      - id: 81234567891
        host_id: usr_alice
        topic: Postmortem Review
        start_time: "2026-11-15T18:00:00Z"
        duration: 45
        recording_files:
          - id: rf_mp4_01
            file_type: MP4
            file_size: 20480000
    webinars:
      - id: 91234567890
        host_id: usr_alice
        topic: Quarterly Security Briefing
        duration: 90
    webhooks:
      - id: wh_zoom_audit
        url: https://collector.simverse/zoom-events
        secret_token: zoom_audit_secret_token
        events: [meeting.ended, recording.completed]
```

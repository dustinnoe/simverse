# Okta SaaS Twin

<span class="sv-pill">Hostnames: `okta.simverse`</span>

The Okta SaaS twin emulates the Okta Management API v1 (`https://okta.simverse/api/v1/*`) and OAuth 2.0 Authorization Server (`https://okta.simverse/oauth2/{authServerId}/v1/*` and `/oauth2/v1/*`)—covering user provisioning and lifecycle transitions, session revocation, MFA factor management, groups, applications, IP/dynamic network zones, automatic System Log audit recording, and outbound Event Hook webhooks.

## Authentication

All `/api/v1/*` endpoints enforce Okta's two documented Management API authentication schemes:

1. **SSWS API Token** (Okta's custom scheme for static administrative API tokens):

```text
Authorization: SSWS <api_token>
```

2. **OAuth 2.0 for Okta** (Bearer access token minted via the Authorization Server):

```text
Authorization: Bearer <oauth_access_token>
```

Schemes are strictly separated: an SSWS API token is rejected if sent with `Bearer`, and an OAuth access token is rejected if sent with `SSWS`. Requests that omit `Authorization`, use an unsupported scheme, or present an unknown, expired, or revoked credential receive HTTP `401 Unauthorized` with Okta's standard error envelope:

```json
{
  "errorCode": "E0000011",
  "errorSummary": "Invalid token provided",
  "errorLink": "E0000011",
  "errorId": "oae4f8a21c90e1b3a7d",
  "errorCauses": []
}
```

### OAuth 2.0 Authorization Server

Both custom/default authorization server paths (`/oauth2/default/v1/*`, `/oauth2/{authServerId}/v1/*`) and the org authorization server paths (`/oauth2/v1/*`) are supported:

- `POST /oauth2/{authServerId}/v1/token` — Mints persistent Bearer access and refresh tokens via `client_credentials`, `authorization_code`, `refresh_token`, or `urn:ietf:params:oauth:grant-type:jwt-bearer`. Accepts client credentials via HTTP Basic Auth (`client_id:client_secret`) or request body parameters.
- `POST /oauth2/{authServerId}/v1/introspect` — Validates an access or refresh token for an authenticated OAuth client and returns RFC 7662 token metadata (`active`, `scope`, `sub`, `iss`, `aud`, `exp`, `iat`, `jti`, `client_id`) or `{"active": false}`.
- `POST /oauth2/{authServerId}/v1/revoke` — Revokes an access or refresh token (`200 OK`) and records an `app.oauth2.token.revoke` entry in the System Log.

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| SSWS API Token | `00simverse_okta_ssws_token` | `Authorization: SSWS 00simverse_okta_ssws_token` |
| OAuth Client ID | `simverse-okta-client` | `POST /oauth2/default/v1/token` (HTTP Basic username or `client_id`) |
| OAuth Client Secret | `simverse-okta-secret` | `POST /oauth2/default/v1/token` (HTTP Basic password or `client_secret`) |

Additional SSWS tokens, Bearer tokens, and OAuth clients can be seeded under `saas.okta.auth`, `saas.okta.tokens`, `saas.okta.api_keys`, or `saas.okta.oauth_clients`.

## Supported Endpoints

List endpoints support Okta's `limit` and `after` cursor parameters (returning RFC 5988 `Link` headers for `self` and `next`), plus SCIM-style `filter` and `search` expressions (`eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`, `le`, `pr`, `and`, `or`).

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth2/{authServerId}/v1/token`, `/oauth2/v1/token` | Mint OAuth 2.0 Bearer access and refresh tokens |
| `POST` | `/oauth2/{authServerId}/v1/introspect`, `/oauth2/v1/introspect` | Inspect whether an OAuth token is active and retrieve claims |
| `POST` | `/oauth2/{authServerId}/v1/revoke`, `/oauth2/v1/revoke` | Revoke an OAuth access or refresh token and log `app.oauth2.token.revoke` |
| `GET`, `POST` | `/api/v1/users` | List users (`?q=`, `?filter=`, `?search=`, `?limit=`, `?after=`) or create a user (`?activate=true\|false`) |
| `GET`, `POST`, `PUT`, `DELETE` | `/api/v1/users/{id}` | Inspect, partially update (`POST`), replace (`PUT`), or deactivate/delete (`DELETE`) a user by ID, login, or email |
| `POST` | `/api/v1/users/{id}/lifecycle/activate` | Transition a `STAGED`, `PROVISIONED`, or `DEPROVISIONED` user to `ACTIVE` (`?sendEmail=false` returns `activationToken`) |
| `POST` | `/api/v1/users/{id}/lifecycle/suspend` | Transition an `ACTIVE` user to `SUSPENDED` and clear active sessions |
| `POST` | `/api/v1/users/{id}/lifecycle/unsuspend` | Transition a `SUSPENDED` user back to `ACTIVE` |
| `POST` | `/api/v1/users/{id}/lifecycle/deactivate` | Transition a user to `DEPROVISIONED` and clear active sessions |
| `POST` | `/api/v1/users/{id}/lifecycle/reset_factors` | Remove all enrolled MFA factors for a user and log `user.mfa.factor.reset_all` |
| `DELETE` | `/api/v1/users/{id}/sessions` | Clear active user sessions (optional `?oauthTokens=true`) and log `user.session.clear` |
| `GET` | `/api/v1/users/{id}/groups` | List groups that the user belongs to |
| `GET`, `POST` | `/api/v1/users/{id}/factors` | List or enroll MFA factors (`push`, `token:software:totp`, `sms`, `email`, `webauthn`) |
| `GET`, `DELETE` | `/api/v1/users/{id}/factors/{factorId}` | Inspect or unenroll a single MFA factor (`204`) |
| `GET`, `POST` | `/api/v1/groups` | List (`?q=`, `?filter=`, `?search=`) or create Okta groups |
| `GET`, `PUT`, `DELETE` | `/api/v1/groups/{id}` | Inspect, update profile, or delete a group (`204`) |
| `GET` | `/api/v1/groups/{id}/users` | List users belonging to a group |
| `PUT`, `DELETE` | `/api/v1/groups/{id}/users/{userId}` | Add or remove a user from a group (`204`; accepts user ID or login/email) |
| `GET`, `POST` | `/api/v1/apps` | List (`?q=`, `?filter=`) or create applications (`OPENID_CONNECT`, `SAML_2_0`, `BOOKMARK`) |
| `GET`, `PUT`, `DELETE` | `/api/v1/apps/{id}` | Inspect, update, or delete an application (`204`) |
| `POST` | `/api/v1/apps/{id}/lifecycle/deactivate`, `/activate` | Deactivate (`INACTIVE`) or activate (`ACTIVE`) an application |
| `GET`, `POST` | `/api/v1/apps/{id}/users` | List or assign users (`AppUser`) to an application |
| `GET`, `DELETE` | `/api/v1/apps/{id}/users/{userId}` | Inspect or unassign a user from an application (`204`) |
| `GET`, `POST` | `/api/v1/zones` | List (`?filter=`) or create IP and Dynamic Network Zones (`POLICY` or `BLOCKLIST`) |
| `GET`, `PUT`, `DELETE` | `/api/v1/zones/{id}` | Inspect, update gateways/proxies/locations, or delete a network zone (`204`) |
| `POST` | `/api/v1/zones/{id}/lifecycle/activate`, `/deactivate` | Toggle a network zone between `ACTIVE` and `INACTIVE` |
| `GET` | `/api/v1/logs` | Query System Log events (`?filter=`, `?q=`, `?since=`, `?until=`, `?sortOrder=`, `?limit=`) |
| `GET`, `POST` | `/api/v1/eventHooks` | List or register outbound Event Hook subscriptions |
| `GET`, `PUT`, `DELETE` | `/api/v1/eventHooks/{id}` | Inspect, update, or delete an Event Hook (`204`) |
| `POST` | `/api/v1/eventHooks/{id}/lifecycle/activate`, `/deactivate`, `/verify` | Manage Event Hook lifecycle and verification status |

!!! info "System Log & Outbound Event Hooks"
    Every mutating operation automatically records a structured Okta `LogEvent` in `/api/v1/logs` (for example `user.lifecycle.suspend`, `user.session.clear`, `user.mfa.factor.reset_all`, `group.user_membership.remove`, and `zone.update`). Active Event Hooks subscribed to matching `eventType` values (or `"*"`) receive asynchronous HTTP `POST` deliveries containing the Okta `com.okta.event_hook` CloudEvents envelope, configured `channel.config.headers`, `channel.config.authScheme` header, and an `X-Okta-Event-Hook-Signature` HMAC-SHA256 hex digest when an auth secret is set.

## Examples

```bash
# Mint an OAuth 2.0 Bearer access token
curl --cacert simverse-ca.pem -X POST \
  -u "simverse-okta-client:simverse-okta-secret" \
  -d "grant_type=client_credentials&scope=okta.users.manage okta.logs.read" \
  https://okta.simverse/oauth2/default/v1/token

# Clear a compromised user's active sessions (lookup by login)
curl --cacert simverse-ca.pem -X DELETE \
  -H "Authorization: SSWS 00simverse_okta_ssws_token" \
  "https://okta.simverse/api/v1/users/alice@acme.simverse/sessions?oauthTokens=true"

# Suspend the compromised user
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: SSWS 00simverse_okta_ssws_token" \
  https://okta.simverse/api/v1/users/alice@acme.simverse/lifecycle/suspend

# Add an attacker IP to a blocklist Network Zone
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: SSWS 00simverse_okta_ssws_token" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Incident-Blocklist",
    "type": "IP",
    "usage": "BLOCKLIST",
    "gateways": [{"type": "CIDR", "value": "198.51.100.42/32"}]
  }' \
  https://okta.simverse/api/v1/zones

# Verify containment events in the Okta System Log
curl --cacert simverse-ca.pem -G \
  -H "Authorization: SSWS 00simverse_okta_ssws_token" \
  --data-urlencode 'filter=eventType eq "user.session.clear" or eventType eq "user.lifecycle.suspend"' \
  https://okta.simverse/api/v1/logs
```

## Minimal Twin & Scenario Configuration

To start with an empty Okta twin using only the built-in default SSWS token and OAuth client:

```yaml
saas:
  okta: {}
```

Supported seed keys under `saas.okta`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `users[]` (with optional nested `factors[]` and `active_sessions`), `factors[]`, `groups[]` (with optional `members[]`), `apps[]` (with optional `users[]`), `zones[]`, `logs[]`, and `event_hooks[]` / `eventHooks[]`.

```yaml
saas:
  okta:
    auth:
      tokens:
        - id: tok-soar-admin
          owner: 00usoaradmin01
          email: soar@acme.simverse
          token: 00acme_soar_ssws_token
      oauth_clients:
        - client_id: acme-iam-automation
          client_secret: acme-iam-secret
          owner: 00usoaradmin01
    users:
      - id: 00ualice0001
        firstName: Alice
        lastName: Chen
        email: alice@acme.simverse
        login: alice@acme.simverse
        department: Security
        factors:
          - id: opf_alice_push
            factorType: push
            provider: OKTA
    groups:
      - id: 00gprodadmins01
        name: Production-Admins
        description: Privileged production infrastructure operators
        members:
          - alice@acme.simverse
    apps:
      - id: 0oaawssso0001
        label: AWS Production SSO
        signOnMode: SAML_2_0
        users:
          - alice@acme.simverse
    zones:
      - id: nzocorp0001
        name: Corporate-VPN-Egress
        type: IP
        usage: POLICY
        gateways:
          - 10.42.0.0/16
    event_hooks:
      - id: whk_siem_01
        name: SIEM Containment Feed
        url: https://collector.simverse/okta-events
        events:
          - user.lifecycle.suspend
          - user.session.clear
        auth_header: Authorization
        auth_value: okta_siem_hook_secret
```

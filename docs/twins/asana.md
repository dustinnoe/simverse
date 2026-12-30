# Asana SaaS Twin

<span class="sv-pill">Hostnames: `asana.simverse`, `app.asana.simverse`</span>

The Asana SaaS twin emulates the Asana REST API v1.0 (`https://app.asana.simverse/api/1.0/*`)—covering OAuth 2.0 token exchange and revocation, workspaces and users, projects and sections, tasks with custom fields, subtasks, dependencies, stories (comments), project membership management, workspace task search, and outbound webhooks with Asana's handshake and HMAC-SHA256 signing.

## Authentication

All `/api/1.0/*` endpoints require an `Authorization: Bearer <token>` header carrying either an Asana Personal Access Token (PAT, formatted as `2/...`) or an OAuth 2.0 access token minted from `POST /-/oauth_token`.

Requests with missing headers, unsupported authentication schemes (such as `Basic` or `Token`), or unknown, expired, or revoked tokens receive HTTP `401 Unauthorized` with Asana's standard error envelope:

```json
{"errors":[{"message":"Not Authorized"}]}
```

The OAuth 2.0 token endpoint (`POST /-/oauth_token`) supports `authorization_code`, `refresh_token`, and `client_credentials` grants using either form/JSON parameters (`client_id`, `client_secret`) or HTTP Basic Auth, returning `access_token`, `refresh_token`, `token_type`, `expires_in`, and the authenticated user's `data` summary. Tokens can be revoked via `POST /-/oauth_revoke`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Personal Access Token (PAT) | `2/simverse_asana_pat_token` | `Authorization: Bearer 2/simverse_asana_pat_token` |
| OAuth 2.0 Client ID | `simverse-asana-client` | `POST /-/oauth_token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-asana-secret` | `POST /-/oauth_token` (`client_secret` or HTTP Basic password) |

Additional PATs, OAuth clients, and credentials can be seeded under `saas.asana.tokens`, `saas.asana.oauth_clients`, or `saas.asana.auth`.

## Supported Endpoints

All `/api/1.0/*` responses wrap payloads in `{"data": ...}` (with optional `next_page` metadata when `?limit=` pagination is requested). `POST` and `PUT` endpoints accept Asana's standard `{"data": {...}}` JSON wrapper as well as form-encoded fields.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/-/oauth_token` | Exchange `authorization_code`, `refresh_token`, or `client_credentials` for Bearer access and refresh tokens |
| `POST` | `/-/oauth_revoke` | Revoke an access or refresh token |
| `GET` | `/api/1.0/users/me` | Return the authenticated Asana user and workspace memberships |
| `GET` | `/api/1.0/users`, `/api/1.0/users/{gid}` | List users (supports `?workspace={gid}`) or retrieve a user by GID |
| `GET` | `/api/1.0/workspaces`, `/api/1.0/workspaces/{gid}` | List workspaces or retrieve a single workspace |
| `GET` | `/api/1.0/workspaces/{gid}/projects` | List projects within a workspace (supports `?archived=true\|false`) |
| `GET` | `/api/1.0/workspaces/{gid}/tasks/search` | Search workspace tasks by `text`, `completed`, `assignee.any`, `projects.any`/`all`, `sections.any`, `due_on`, `due_on.before`/`after`, `is_subtask`, `is_blocked`, `custom_fields.{gid}.value`/`is_set`, and `sort_by` |
| `GET`, `POST` | `/api/1.0/projects` | List projects (supports `?workspace=`, `?archived=`) or create a project |
| `GET`, `PUT`, `DELETE` | `/api/1.0/projects/{gid}` | Retrieve, update, or delete a project |
| `GET`, `POST` | `/api/1.0/projects/{gid}/sections` | List or create sections in a project |
| `GET` | `/api/1.0/projects/{gid}/tasks` | List tasks belonging to a project |
| `GET` | `/api/1.0/sections/{gid}/tasks` | List tasks placed in a section |
| `POST` | `/api/1.0/sections/{gid}/addTask` | Place or move a task into a section (`{"data":{"task":"<gid>"}}`) |
| `GET`, `POST` | `/api/1.0/tasks` | List tasks (filterable by `workspace`, `project`, `section`, `assignee`, `completed`) or create a task with `notes`, `due_on`, `assignee`, `projects`, `completed`, and `custom_fields` |
| `GET`, `PUT`, `DELETE` | `/api/1.0/tasks/{gid}` | Retrieve, update (merges `custom_fields`, tracks `completed_at`), or delete a task |
| `GET`, `POST` | `/api/1.0/tasks/{gid}/subtasks` | List or create subtasks under a parent task |
| `GET`, `POST` | `/api/1.0/tasks/{gid}/dependencies` | List or add task dependencies |
| `POST` | `/api/1.0/tasks/{gid}/addDependencies` | Attach dependency task GIDs (`{"data":{"dependencies":["..."]}}`) |
| `POST` | `/api/1.0/tasks/{gid}/removeDependencies` | Detach dependency task GIDs |
| `GET`, `POST` | `/api/1.0/tasks/{gid}/stories` | List or add task comments (`resource_subtype: "comment_added"`) |
| `POST` | `/api/1.0/tasks/{gid}/addProject` | Add a task to a project (and optional `section`) |
| `POST` | `/api/1.0/tasks/{gid}/removeProject` | Remove a task from a project |
| `GET`, `POST` | `/api/1.0/webhooks` | List webhooks (filterable by `workspace`/`resource`) or register a webhook after verifying Asana's `X-Hook-Secret` handshake |
| `GET`, `DELETE` | `/api/1.0/webhooks/{gid}` | Retrieve or delete a webhook subscription |

!!! info "Webhook Handshake & Signatures"
    - When `POST /api/1.0/webhooks` is called, the twin sends an HTTP `POST` to `target` carrying a random `X-Hook-Secret` header and requires a `2xx` response echoing the identical `X-Hook-Secret` header before activating the webhook.
    - Subsequent event deliveries (`{"events":[...]}`) are dispatched asynchronously with an `X-Hook-Signature` header containing the lowercase hex HMAC-SHA256 digest of the raw JSON body signed with the handshake secret.
    - Webhooks declared in scenario YAML under `saas.asana.webhooks` are persisted immediately without performing a live handshake at seed time.

## Examples

```bash
# Verify identity with the built-in Personal Access Token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer 2/simverse_asana_pat_token" \
  https://app.asana.simverse/api/1.0/users/me

# Exchange an OAuth 2.0 authorization code for access and refresh tokens
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=authorization_code" \
  -d "client_id=simverse-asana-client" \
  -d "client_secret=simverse-asana-secret" \
  -d "code=authz_code_42" \
  https://app.asana.simverse/-/oauth_token

# Create a project and add a task with custom fields
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer 2/simverse_asana_pat_token" \
  -H "Content-Type: application/json" \
  -d '{"data":{"name":"Incident Response","workspace":"1200000000000001"}}' \
  https://app.asana.simverse/api/1.0/projects

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer 2/simverse_asana_pat_token" \
  -H "Content-Type: application/json" \
  -d '{"data":{"name":"Revoke leaked CI key","projects":["prj-ir"],"due_on":"2026-12-31","custom_fields":{"cf_severity":"Critical"}}}' \
  https://app.asana.simverse/api/1.0/tasks

# Search open critical tasks across the workspace
curl --cacert simverse-ca.pem -G \
  -H "Authorization: Bearer 2/simverse_asana_pat_token" \
  --data-urlencode "completed=false" \
  --data-urlencode "custom_fields.cf_severity.value=Critical" \
  https://app.asana.simverse/api/1.0/workspaces/1200000000000001/tasks/search
```

## Minimal Twin & Scenario Configuration

To start with an empty Asana twin using only the default workspace (`1200000000000001`), default user (`1200000000000010`), and built-in credentials:

```yaml
saas:
  asana: {}
```

Supported seed keys under `saas.asana`: `auth` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `workspaces[]`, `users[]`, `projects[]` (with optional nested `sections[]` and `tasks[]`), `sections[]`, `tasks[]` (with optional `section`, `memberships[]`, `custom_fields`, `dependencies[]`, and nested `stories[]`), `stories[]`, and `webhooks[]`.

```yaml
saas:
  asana:
    tokens:
      - id: pat-secops
        owner: usr-alice
        email: alice@acme.simverse
        token: 2/secops_scenario_pat_token
    workspaces:
      - gid: ws-acme
        name: Acme Corp
        is_organization: true
    users:
      - gid: usr-alice
        name: Alice Chen
        email: alice@acme.simverse
        workspaces: [ws-acme]
    projects:
      - gid: prj-ir
        name: Security Incidents
        workspace: ws-acme
        sections:
          - gid: sec-triage
            name: Triage
          - gid: sec-contained
            name: Contained
    tasks:
      - gid: task-ir-01
        name: Rotate compromised deployment token
        notes: Investigate CI runner logs and revoke exposed PAT.
        projects: [prj-ir]
        section: sec-triage
        assignee: usr-alice
        due_on: "2026-12-31"
        custom_fields:
          cf_severity: Critical
        stories:
          - text: Alert triaged by SOC on-call.
    webhooks:
      - gid: wh-ir-audit
        resource: prj-ir
        target: https://collector.simverse/asana-events
        secret: asana_audit_hook_secret
```

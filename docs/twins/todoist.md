# Todoist SaaS Twin

<span class="sv-pill">Hostnames: `todoist.simverse`, `api.todoist.simverse`</span>

The Todoist SaaS twin emulates the Todoist REST API v2 (`https://api.todoist.simverse/rest/v2/*`) and OAuth 2.0 token lifecycle—covering projects, sections, tasks (with priorities, due dates, subtasks, close/reopen transitions, and filter queries), personal labels, task/project comments, `X-Request-Id` POST idempotency, and signed outbound webhooks.

## Authentication

All `/rest/v2/*` endpoints require a Bearer token in the `Authorization` header:

```text
Authorization: Bearer <api_token>
```

Both personal API tokens and OAuth 2.0 access tokens minted from `POST /oauth/access_token` are accepted. Missing, malformed, unknown, or revoked tokens return HTTP `401 Unauthorized`:

```json
{"error":"Forbidden","message":"Invalid token"}
```

The OAuth 2.0 endpoints (`POST /oauth/access_token` and `POST /oauth/revoke` / `POST /sync/v9/access_tokens/revoke`) authenticate using `client_id` and `client_secret` (submitted via form-urlencoded body, JSON body, or HTTP Basic Auth) and return `{"access_token":"...","token_type":"Bearer"}`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Personal API Token | `simverse_todoist_api_token` | `Authorization: Bearer simverse_todoist_api_token` |
| OAuth 2.0 Client | `simverse-todoist-client` / `simverse-todoist-secret` | `POST /oauth/access_token` and `POST /oauth/revoke` |

Additional tokens, API keys, and OAuth clients can be seeded under `saas.todoist.tokens`, `saas.todoist.oauth_clients`, or `saas.todoist.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth/access_token` | Exchange `client_id`, `client_secret`, and `code` for a persistent Bearer access token |
| `POST` | `/oauth/revoke`, `/sync/v9/access_tokens/revoke` | Revoke an issued access token using client credentials (`204 No Content`) |
| `GET`, `POST` | `/rest/v2/projects` | List all projects or create a new project (`name`, `parent_id`, `color`, `is_favorite`, `view_style`) |
| `GET`, `POST`, `DELETE` | `/rest/v2/projects/{id}` | Retrieve, update (`POST`), or cascade-delete a project (`403` on the Inbox project) |
| `GET` | `/rest/v2/projects/{id}/collaborators` | List collaborators for a project |
| `GET`, `POST` | `/rest/v2/sections` | List sections (filter with `?project_id=`) or create a section |
| `GET`, `POST`, `DELETE` | `/rest/v2/sections/{id}` | Retrieve, rename (`POST`), or delete a section and its tasks |
| `GET`, `POST` | `/rest/v2/tasks` | List active tasks (filter with `project_id`, `section_id`, `label`, `ids`, `filter`) or create a task (defaults to Inbox if `project_id` is omitted) |
| `GET`, `POST`, `DELETE` | `/rest/v2/tasks/{id}` | Retrieve, update (`POST`), or delete a task (cascading subtasks and comments) |
| `POST` | `/rest/v2/tasks/{id}/close` | Mark a task completed (`204 No Content`; hides it from active task listings) |
| `POST` | `/rest/v2/tasks/{id}/reopen` | Reopen a completed task (`204 No Content`) |
| `GET`, `POST` | `/rest/v2/labels` | List personal labels or create a new label |
| `GET`, `POST`, `DELETE` | `/rest/v2/labels/{id}` | Retrieve, update (propagates renames to tasks), or delete a label (strips it from tasks) |
| `GET` | `/rest/v2/labels/shared` | List label names referenced on tasks that are not personal labels |
| `GET`, `POST` | `/rest/v2/comments` | List comments (requires `?task_id=` or `?project_id=`) or post a comment |
| `GET`, `POST`, `DELETE` | `/rest/v2/comments/{id}` | Retrieve, edit (`POST`), or delete a comment |
| `GET`, `POST`, `DELETE` | `/rest/v2/webhooks`, `/rest/v2/webhooks/{id}` | Manage outbound webhook subscriptions signed with `X-Todoist-Hmac-SHA256` (Base64 HMAC-SHA256) |
| `GET` | `/rest/v2/webhooks/deliveries` | Inspect recorded outbound webhook delivery attempts |

!!! tip "POST Idempotency (`X-Request-Id`)"
    Any `POST /rest/v2/*` request carrying an `X-Request-Id` header caches its `2xx` response in Simverse's persistent store. Replaying the request with the same `X-Request-Id` returns the original response without duplicating records.

## Examples

```bash
# Exchange an OAuth 2.0 authorization code for a Bearer token
curl --cacert simverse-ca.pem -X POST https://todoist.simverse/oauth/access_token \
  -d "client_id=simverse-todoist-client" \
  -d "client_secret=simverse-todoist-secret" \
  -d "code=authz_code_42"

# Create a project
curl --cacert simverse-ca.pem -X POST https://api.todoist.simverse/rest/v2/projects \
  -H "Authorization: Bearer simverse_todoist_api_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Incident Response","color":"berry_red","view_style":"board"}'

# Create an urgent task idempotently with X-Request-Id
curl --cacert simverse-ca.pem -X POST https://api.todoist.simverse/rest/v2/tasks \
  -H "Authorization: Bearer simverse_todoist_api_token" \
  -H "Content-Type: application/json" \
  -H "X-Request-Id: 9a7f3c8e-1b2a-4c5d-8e9f-000000000001" \
  -d '{
    "content": "Rotate compromised staging API key",
    "description": "Revoke old key and redeploy worker secret",
    "project_id": "proj-secops",
    "labels": ["security", "urgent"],
    "priority": 4,
    "due_string": "tomorrow"
  }'

# Close and reopen a task
curl --cacert simverse-ca.pem -X POST https://api.todoist.simverse/rest/v2/tasks/task-1/close \
  -H "Authorization: Bearer simverse_todoist_api_token"

curl --cacert simverse-ca.pem -X POST https://api.todoist.simverse/rest/v2/tasks/task-1/reopen \
  -H "Authorization: Bearer simverse_todoist_api_token"
```

## Minimal Twin & Scenario Configuration

To start with an empty workspace using the built-in default API token and OAuth client:

```yaml
saas:
  todoist: {}
```

Supported seed keys under `saas.todoist`: `auth` / `tokens` / `oauth_clients` / `credentials`, `projects[]`, `sections[]`, `labels[]`, `tasks[]`, `comments[]`, and `webhooks[]`.

```yaml
saas:
  todoist:
    tokens:
      - id: tok-ops
        owner: secops-bot
        token: todoist_secops_scenario_token
    projects:
      - id: proj-secops
        name: Security Operations
        color: berry_red
        is_favorite: true
        view_style: board
    sections:
      - id: sec-triage
        project_id: proj-secops
        name: Active Triage
    labels:
      - id: lbl-urgent
        name: urgent
        color: red
    tasks:
      - id: task-1
        project_id: proj-secops
        section_id: sec-triage
        content: Audit egress firewall rules
        description: Verify production deny-all outbound policy
        labels: [urgent]
        priority: 4
        due_date: "2026-12-31"
    comments:
      - id: cmt-1
        task_id: task-1
        content: Initial audit kicked off by secops-bot
    webhooks:
      - id: wh-audit
        url: https://collector.simverse/todoist-events
        secret: simverse-todoist-secret
        events: ["item:added", "item:completed", "note:added"]
```

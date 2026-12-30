# ClickUp SaaS Twin

<span class="sv-pill">Hostnames: `clickup.simverse`, `api.clickup.simverse`</span>

The ClickUp SaaS twin emulates the ClickUp REST API v2 (`https://api.clickup.simverse/api/v2/*`)—covering Personal API Tokens and OAuth 2.0 token issuance, authenticated user and workspace (`team`) discovery, full Space -> Folder -> List hierarchy management, task CRUD with status/assignee/tag/pagination filtering, comments, checklists, and HMAC-SHA256 signed outbound webhooks.

## Authentication

All `/api/v2/*` endpoints (except `POST /api/v2/oauth/token`) enforce ClickUp's two documented authentication schemes:

1. **Personal API Token (raw header without `Bearer`)** — pass the token directly in the `Authorization` header:
   ```text
   Authorization: pk_simverse_clickup_token
   ```
2. **OAuth 2.0 Access Token (`Bearer` scheme)** — mint an access token from `POST /api/v2/oauth/token` and pass it with `Bearer`:
   ```text
   Authorization: Bearer <access_token>
   ```

Requests that omit the `Authorization` header receive HTTP `401 Unauthorized` with ClickUp's missing-header error envelope:

```json
{"err":"Authorization header required","ECODE":"OAUTH_017"}
```

Requests that use an unsupported scheme (such as `Basic`, `Token`, or a Personal API Token prefixed with `Bearer`), or present an unknown, expired, or revoked token receive HTTP `401 Unauthorized`:

```json
{"err":"Token invalid","ECODE":"OAUTH_025"}
```

### Built-in Default Credentials

| Credential Type | Value | Usage |
| :--- | :--- | :--- |
| Personal API Token | `pk_simverse_clickup_token` | `Authorization: pk_simverse_clickup_token` |
| OAuth 2.0 Client ID | `simverse-clickup-client` | `POST /api/v2/oauth/token` (`client_id` in query, JSON/form body, or HTTP Basic) |
| OAuth 2.0 Client Secret | `simverse-clickup-secret` | `POST /api/v2/oauth/token` (`client_secret` in query, JSON/form body, or HTTP Basic) |

`POST /api/v2/oauth/token` supports ClickUp's native authorization code exchange (`client_id`, `client_secret`, `code` in query parameters or JSON/form body, with or without `grant_type`) as well as `grant_type=client_credentials` and `grant_type=refresh_token`.

Additional personal tokens, Bearer tokens, and OAuth clients can be seeded under `saas.clickup.tokens`, `saas.clickup.api_keys`, `saas.clickup.oauth_clients`, or `saas.clickup.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/api/v2/oauth/token` | Exchange `client_id`, `client_secret`, and `code` (or `client_credentials` / `refresh_token`) for a Bearer `access_token` |
| `GET` | `/api/v2/user` | Return the authenticated ClickUp user profile |
| `GET` | `/api/v2/team` | List authorized Workspaces (teams) and their members |
| `GET`, `POST` | `/api/v2/team/{team_id}/space` | List (`?archived=true\|false`) or create Spaces inside a Workspace |
| `GET`, `PUT`, `DELETE` | `/api/v2/space/{space_id}` | Retrieve, update, or delete a Space |
| `GET`, `POST` | `/api/v2/space/{space_id}/folder` | List or create Folders inside a Space |
| `GET`, `PUT`, `DELETE` | `/api/v2/folder/{folder_id}` | Retrieve (with nested Lists), update, or delete a Folder |
| `GET`, `POST` | `/api/v2/folder/{folder_id}/list` | List or create Lists inside a Folder |
| `GET`, `POST` | `/api/v2/space/{space_id}/list` | List or create folderless Lists directly inside a Space |
| `GET`, `PUT`, `DELETE` | `/api/v2/list/{list_id}` | Retrieve, update, or delete a List |
| `GET`, `POST` | `/api/v2/list/{list_id}/task` | List tasks (supports `statuses[]`, `assignees[]`, `tags[]`, `include_closed`, `archived`, `subtasks`, `order_by`, `reverse`, `page`) or create a task |
| `GET` | `/api/v2/team/{team_id}/task` | Query filtered tasks across a Workspace (supports all list filters plus `space_ids[]`, `project_ids[]`, `list_ids[]`) |
| `GET`, `PUT`, `DELETE` | `/api/v2/task/{task_id}` | Retrieve (with hydrated checklists), update (`name`, `description`, `status`, `priority`, `assignees`, `due_date`, `tags`, `custom_fields`), or delete (`204`) a task |
| `POST` | `/api/v2/task/{task_id}/field/{field_id}` | Set or update a custom field value on a task |
| `GET`, `POST` | `/api/v2/task/{task_id}/comment` | List or post comments on a task |
| `PUT`, `DELETE` | `/api/v2/comment/{comment_id}` | Edit or delete an existing task comment |
| `POST` | `/api/v2/task/{task_id}/checklist` | Create a checklist on a task |
| `PUT`, `DELETE` | `/api/v2/checklist/{checklist_id}` | Rename/reorder or delete a checklist |
| `POST` | `/api/v2/checklist/{checklist_id}/checklist_item` | Add an item to a checklist |
| `PUT`, `DELETE` | `/api/v2/checklist/{checklist_id}/checklist_item/{item_id}` | Update (`name`, `assignee`, `resolved`, `parent`) or remove a checklist item |
| `GET`, `POST` | `/api/v2/team/{team_id}/webhook` | List or create Workspace webhooks (returns generated `secret`) |
| `PUT`, `DELETE` | `/api/v2/webhook/{webhook_id}` | Update (`endpoint`, `events`, `status`) or delete a webhook |

!!! info "Task Defaults & Outbound Webhook Signatures"
    - When `GET /api/v2/list/{list_id}/task` or `GET /api/v2/team/{team_id}/task` is called without `include_closed=true` or an explicit `statuses[]` filter, tasks with a closed status (`complete`, `closed`, `done`) are excluded to match ClickUp's default behavior.
    - `PUT /api/v2/task/{task_id}` accepts ClickUp's `{"assignees": {"add": [...], "rem": [...]}}` patch format as well as a direct user-ID array.
    - Active webhooks receive asynchronous HTTP `POST` JSON payloads for matching events (`taskCreated`, `taskUpdated`, `taskStatusUpdated`, `taskDeleted`, `taskCommentPosted`, `spaceCreated`, `folderCreated`, `listCreated`, etc., or `"*"`), signed with `X-Signature` containing the lowercase hex HMAC-SHA256 digest of the raw request body using the webhook's `secret`.

## Examples

```bash
# Verify the default Personal API Token (raw Authorization header, no Bearer prefix)
curl --cacert simverse-ca.pem \
  -H "Authorization: pk_simverse_clickup_token" \
  https://api.clickup.simverse/api/v2/user

# Exchange an OAuth 2.0 authorization code (ClickUp query format)
curl --cacert simverse-ca.pem -X POST \
  "https://api.clickup.simverse/api/v2/oauth/token?client_id=simverse-clickup-client&client_secret=simverse-clickup-secret&code=auth_code_123"

# List authorized Workspaces (teams) using the default Personal API Token
curl --cacert simverse-ca.pem \
  -H "Authorization: pk_simverse_clickup_token" \
  https://api.clickup.simverse/api/v2/team

# Create a Space and a folderless List, then create a Task
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: pk_simverse_clickup_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Security Operations","multiple_assignees":true}' \
  https://api.clickup.simverse/api/v2/team/9001001/space

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: pk_simverse_clickup_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Rotate staging API key","status":"in progress","priority":1,"assignees":[1001],"tags":["secops"]}' \
  https://api.clickup.simverse/api/v2/list/lst-sev1/task

# Query tasks filtered by status and tag
curl --cacert simverse-ca.pem -G \
  -H "Authorization: pk_simverse_clickup_token" \
  --data-urlencode "statuses[]=in progress" \
  --data-urlencode "tags[]=secops" \
  https://api.clickup.simverse/api/v2/list/lst-sev1/task
```

## Minimal Twin & Scenario Configuration

To start with an empty Workspace (`9001001` — `Simverse Workspace`) and the built-in default credentials:

```yaml
saas:
  clickup: {}
```

Supported seed keys under `saas.clickup`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `teams[]` (with optional nested `spaces[]`), `spaces[]` (with optional nested `folders[]` and folderless `lists[]`), `folders[]` (with optional nested `lists[]`), `lists[]` (with optional nested `tasks[]`), `tasks[]` (with optional nested `comments[]` and `checklists[]`), `comments[]`, `checklists[]`, and `webhooks[]`.

```yaml
saas:
  clickup:
    tokens:
      - id: tok-secops
        token: pk_secops_scenario_token
        owner: Dana SecOps
        email: dana@acme.simverse
    users:
      - id: 4201
        username: Dana SecOps
        email: dana@acme.simverse
    teams:
      - id: "9001001"
        name: Acme Security
        spaces:
          - id: sp-ir
            name: Incident Response
            folders:
              - id: fld-active
                name: Active Incidents
                lists:
                  - id: lst-sev1
                    name: SEV-1 Queue
                    tasks:
                      - id: tsk-ir-1
                        name: Revoke leaked CI token
                        description: Exposed in build pipeline output
                        status: in progress
                        priority: 1
                        assignees: [4201]
                        tags: [sev1, iam]
                        checklists:
                          - name: Containment Checklist
                            items:
                              - name: Revoke compromised key
                                resolved: true
                              - name: Review audit trail
                                resolved: false
    webhooks:
      - id: wh-ir-audit
        team_id: "9001001"
        endpoint: https://collector.simverse/clickup-events
        events: [taskCreated, taskStatusUpdated, taskCommentPosted]
        secret: whsec_clickup_audit
```

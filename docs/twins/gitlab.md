# GitLab SaaS Twin

<span class="sv-pill">Hostnames: `gitlab.simverse`</span>

The GitLab SaaS twin emulates the GitLab REST API v4 (`https://gitlab.simverse/api/v4/*`) and OAuth 2.0 token endpoints—covering users and blocking, Personal Access Token (PAT) lifecycle and immediate revocation, projects addressed by numeric ID or URL-encoded `namespace%2Fproject` path, issues and notes, merge requests with approvals and merges, CI/CD pipelines and jobs (including cancel and retry), and outbound project webhooks with `X-Gitlab-Event` and `X-Gitlab-Token` headers.

## Authentication

All `/api/v4/*` endpoints enforce GitLab's documented authentication headers:

1. **`PRIVATE-TOKEN: <glpat-...>`** — Personal, Project, or Group Access Token.
2. **`Authorization: Bearer <token>`** — Either an OAuth 2.0 access token minted from `POST /oauth/token` or a GitLab PAT.

Requests with missing credentials, unsupported schemes (such as `Authorization: Basic` or `Authorization: Token`), unknown tokens, revoked tokens, or tokens belonging to blocked users receive HTTP `401 Unauthorized` with GitLab's exact error payload:

```json
{"message":"401 Unauthorized"}
```

The OAuth 2.0 token endpoint (`POST /oauth/token`) supports `client_credentials`, `authorization_code`, and `refresh_token` grants via form/JSON body parameters (`client_id`, `client_secret`) or HTTP Basic Auth, returning `access_token`, `refresh_token`, `token_type`, `expires_in`, `scope`, and `created_at`. Access or refresh tokens can be revoked via `POST /oauth/revoke`.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Personal Access Token (PAT) | `glpat-simverse-gitlab-token` | `PRIVATE-TOKEN: glpat-simverse-gitlab-token` or `Authorization: Bearer glpat-simverse-gitlab-token` |
| OAuth 2.0 Client ID | `simverse-gitlab-client` | `POST /oauth/token` (`client_id` or HTTP Basic username) |
| OAuth 2.0 Client Secret | `simverse-gitlab-secret` | `POST /oauth/token` (`client_secret` or HTTP Basic password) |

The built-in PAT authenticates as administrator user `root` (ID `1`). Revoking a PAT via `DELETE /api/v4/personal_access_tokens/{id}` immediately invalidates the token in Simverse's persistent credential store so subsequent requests fail with `401 Unauthorized`.

## Supported Endpoints

List endpoints support `?page=` and `?per_page=` pagination and return GitLab's standard `X-Total`, `X-Total-Pages`, `X-Per-Page`, `X-Page`, `X-Next-Page`, and `X-Prev-Page` headers. All `/api/v4/projects/{id}...` routes accept either a numeric project ID (for example `1`) or a URL-encoded `namespace%2Fproject` path (for example `acme%2Fpayments-api`).

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST` | `/oauth/token` | Exchange `client_credentials`, `authorization_code`, or `refresh_token` for OAuth 2.0 Bearer access and refresh tokens |
| `POST` | `/oauth/revoke` | Revoke an OAuth 2.0 access/refresh token (or PAT) |
| `GET` | `/api/v4/user` | Return the currently authenticated GitLab user |
| `GET`, `POST` | `/api/v4/users` | List users (filterable by `username`, `search`, `active`, `blocked`, `admins`) or create a user |
| `GET`, `PUT`, `DELETE` | `/api/v4/users/{id}` | Retrieve, update, or delete a user |
| `POST` | `/api/v4/users/{id}/block` | Block a user (`state: "blocked"`), preventing API access with their tokens |
| `POST` | `/api/v4/users/{id}/unblock` | Unblock a user (`state: "active"`) |
| `GET`, `POST` | `/api/v4/personal_access_tokens` | List PATs (filterable by `user_id`, `revoked`, `state`, `search`) or mint a new PAT (returns plaintext `token` once) |
| `GET`, `DELETE` | `/api/v4/personal_access_tokens/self` | Inspect or revoke the PAT used for the current request |
| `GET`, `DELETE` | `/api/v4/personal_access_tokens/{id}` | Inspect or immediately revoke a PAT by ID |
| `GET`, `POST` | `/api/v4/projects` | List projects (filterable by `search`, `visibility`, `archived`, `topic`, `owned`) or create a project |
| `GET`, `PUT`, `DELETE` | `/api/v4/projects/{id}` | Retrieve, update, or delete a project (numeric ID or URL-encoded `namespace%2Fproject`) |
| `GET`, `POST` | `/api/v4/projects/{id}/issues` | List issues (filterable by `state`, `labels`, `search`, `assignee_id`, `author_id`, `confidential`) or open an issue |
| `GET`, `PUT`, `DELETE` | `/api/v4/projects/{id}/issues/{iid}` | Retrieve, update (supports `state_event: "close"\|"reopen"`, `add_labels`, `remove_labels`), or delete an issue |
| `GET`, `POST` | `/api/v4/projects/{id}/issues/{iid}/notes` | List or append notes (comments) on an issue |
| `GET`, `POST` | `/api/v4/projects/{id}/merge_requests` | List MRs (filterable by `state`, `source_branch`, `target_branch`, `labels`, `search`) or open a merge request |
| `GET`, `PUT`, `DELETE` | `/api/v4/projects/{id}/merge_requests/{iid}` | Retrieve, update, close/reopen, or delete a merge request |
| `POST` | `/api/v4/projects/{id}/merge_requests/{iid}/approve` | Record approval from the authenticated user on a merge request |
| `PUT` | `/api/v4/projects/{id}/merge_requests/{iid}/merge` | Merge an open, non-draft merge request (`state: "merged"`, sets `merge_commit_sha`, `merged_by`, `merged_at`) |
| `GET`, `POST` | `/api/v4/projects/{id}/merge_requests/{iid}/notes` | List or append notes on a merge request |
| `GET`, `POST` | `/api/v4/projects/{id}/pipeline`, `/pipelines` | List pipelines (filterable by `status`, `ref`, `sha`, `source`) or trigger a new pipeline (`ref` in JSON body or query string) |
| `GET`, `DELETE` | `/api/v4/projects/{id}/pipelines/{pipeline_id}` | Retrieve (also supports `latest`) or delete a pipeline |
| `POST` | `/api/v4/projects/{id}/pipelines/{pipeline_id}/cancel` | Cancel a pipeline and its non-terminal jobs |
| `POST` | `/api/v4/projects/{id}/pipelines/{pipeline_id}/retry` | Retry a canceled or failed pipeline and restart failed/canceled jobs |
| `GET` | `/api/v4/projects/{id}/pipelines/{pipeline_id}/jobs` | List jobs in a pipeline (filterable by `scope` / `scope[]`) |
| `GET`, `POST` | `/api/v4/projects/{id}/hooks` | List or register project webhooks |
| `GET`, `PUT`, `DELETE` | `/api/v4/projects/{id}/hooks/{hook_id}` | Retrieve, update, or delete a project webhook |

!!! info "Outbound Webhook Delivery"
    When an issue, merge request, note, or pipeline event occurs on a project with matching webhooks (`issues_events`, `confidential_issues_events`, `merge_requests_events`, `note_events`, `pipeline_events`), the twin dispatches an asynchronous JSON `POST` to each hook URL with:

    - `X-Gitlab-Event`: `Issue Hook`, `Confidential Issue Hook`, `Merge Request Hook`, `Note Hook`, or `Pipeline Hook`
    - `X-Gitlab-Token`: the webhook's configured secret token (omitted from `GET` responses, included on delivery)
    - `X-Gitlab-Event-UUID` and `X-Gitlab-Instance`

## Examples

```bash
# Verify identity using the built-in Personal Access Token
curl --cacert simverse-ca.pem \
  -H "PRIVATE-TOKEN: glpat-simverse-gitlab-token" \
  https://gitlab.simverse/api/v4/user

# Mint an OAuth 2.0 Bearer access token
curl --cacert simverse-ca.pem -X POST \
  -d "grant_type=client_credentials" \
  -d "client_id=simverse-gitlab-client" \
  -d "client_secret=simverse-gitlab-secret" \
  https://gitlab.simverse/oauth/token

# Create a project under the acme namespace and open an issue using URL-encoded path
curl --cacert simverse-ca.pem -X POST \
  -H "PRIVATE-TOKEN: glpat-simverse-gitlab-token" \
  -H "Content-Type: application/json" \
  -d '{"name":"Payments API","path":"payments-api","namespace":"acme","visibility":"private"}' \
  https://gitlab.simverse/api/v4/projects

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer glpat-simverse-gitlab-token" \
  -H "Content-Type: application/json" \
  -d '{"title":"Rotate exposed runner token","labels":"security,urgent"}' \
  https://gitlab.simverse/api/v4/projects/acme%2Fpayments-api/issues

# Trigger a CI pipeline and inspect its jobs
curl --cacert simverse-ca.pem -X POST \
  -H "PRIVATE-TOKEN: glpat-simverse-gitlab-token" \
  "https://gitlab.simverse/api/v4/projects/acme%2Fpayments-api/pipeline?ref=main"

# Immediately revoke a compromised PAT by ID
curl --cacert simverse-ca.pem -X DELETE \
  -H "PRIVATE-TOKEN: glpat-simverse-gitlab-token" \
  https://gitlab.simverse/api/v4/personal_access_tokens/50
```

## Minimal Twin & Scenario Configuration

To start with a clean GitLab twin containing only the default `root` administrator user and built-in credentials:

```yaml
saas:
  gitlab: {}
```

Supported seed keys under `saas.gitlab`: `auth` / `tokens[]` / `api_keys[]` / `oauth_clients[]` / `credentials[]`, `users[]`, `personal_access_tokens[]`, `projects[]`, `issues[]` (with optional nested `notes[]`), `merge_requests[]` (with optional `approved_by[]` and nested `notes[]`), `notes[]`, `pipelines[]` (with optional nested `jobs[]`), `jobs[]`, and `hooks[]` (or `webhooks[]`).

```yaml
saas:
  gitlab:
    users:
      - id: 10
        username: svc-runner
        name: CI Runner Service Account
        email: svc-runner@acme.simverse
    personal_access_tokens:
      - id: 50
        name: leaked-runner-pat
        user_id: 10
        token: glpat-leaked-runner-secret
        scopes: [api, write_repository]
    projects:
      - id: 100
        name: Payments API
        path_with_namespace: acme/payments-api
        visibility: private
        default_branch: main
    issues:
      - project: acme/payments-api
        title: "Investigate anomalous CI pipeline run"
        labels: [security, incident]
        notes:
          - body: "Opened from SIEM alert."
            author: svc-runner
    merge_requests:
      - project: acme/payments-api
        title: "Mask PAT prefixes in runner logs"
        source_branch: fix/mask-glpat
        target_branch: main
        approved_by: [root]
    pipelines:
      - id: 500
        project: acme/payments-api
        ref: main
        status: running
        jobs:
          - name: build
            stage: build
            status: success
          - name: test
            stage: test
            status: running
    hooks:
      - project: acme/payments-api
        url: https://collector.simverse/gitlab-events
        token: gitlab-webhook-secret
        issues_events: true
        merge_requests_events: true
        pipeline_events: true
```

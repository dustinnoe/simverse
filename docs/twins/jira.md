# Jira SaaS Twin

<span class="sv-pill">Hostname: `jira.simverse`</span>

The Jira SaaS twin emulates Jira Cloud/Server REST API v3 (and v2 aliases), including projects, issues, comments, workflow state transitions, and JQL search queries.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/rest/api/3/project` | List or create Jira projects |
| `GET` | `/rest/api/3/project/{key}` | Fetch project details by key |
| `POST` | `/rest/api/3/issue` | Create an issue (supports Jira nested `fields` or flat payloads) |
| `GET`, `PUT`, `DELETE` | `/rest/api/3/issue/{key}` | Fetch, update, or delete an issue |
| `GET`, `POST` | `/rest/api/3/issue/{key}/comment` | List or add comments on an issue |
| `GET`, `POST` | `/rest/api/3/issue/{key}/transitions` | List available workflow transitions or transition an issue |
| `GET`, `POST` | `/rest/api/3/search` | Search issues using JQL (`?jql=...` or JSON `{"jql":"..."}`) |

## Workflow Transitions

Transition requests match by transition `id` or `name` (case-insensitive):

| ID | Transition Name | Resulting Status |
| :--- | :--- | :--- |
| `11` | `To Do` | `To Do` |
| `21` | `In Progress` | `In Progress` |
| `31` | `In Review` | `In Review` |
| `41` | `Done` | `Done` |
| `51` | `Escalated` | `Escalated` |
| `61` | `Closed` | `Closed` |

## Supported JQL Grammar

The built-in JQL evaluator supports `AND`, `OR`, `=`, `!=`, and `~` (substring match) across:
`project`, `key`, `status`, `priority`, `assignee`, `issuetype`, `summary`, `text`, and `labels`.

```bash
# Search open critical security tickets
curl --cacert simverse-ca.pem -G https://jira.simverse/rest/api/3/search \
  --data-urlencode 'jql=project = SEC AND status != Done AND priority = Critical'

# Transition SEC-404 to Done
curl --cacert simverse-ca.pem -X POST https://jira.simverse/rest/api/3/issue/SEC-404/transitions \
  -H "Content-Type: application/json" \
  -d '{"transition":{"name":"Done"}}'
```

## Minimal Twin & Scenario Configuration

The Jira twin is auto-registered when `simversed` starts (`saas: { jira: {} }` to seed empty). Supported seed keys under `saas.jira`:

- `projects[]`: `key` *(required)*, `name`, `lead`, `next_number` *(default `1`)*
- `issues[]`: `project_key` *(inferred from `key`, default `SEC`)*, `key` *(auto-generated if omitted)*, `summary`, `description`, `issue_type` *(default `Task`)*, `status` *(default `To Do`)*, `priority` *(default `Medium`)*, `assignee`, `labels[]`, `comments[]`

```yaml
saas:
  jira:
    projects:
      - key: SEC
        name: Security Operations
        lead: alice
    issues:
      - key: SEC-404
        summary: "Revoke leaked build token"
        priority: Critical
        labels: [incident]
```

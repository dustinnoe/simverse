# Linear SaaS Twin

<span class="sv-pill">Hostnames: `linear.simverse`, `api.linear.simverse`</span>

The Linear SaaS twin emulates the Linear GraphQL API (`POST /graphql`) and OAuth 2.0 endpoints (`POST /oauth/token`, `POST /oauth/revoke`)—covering organizations, users, teams and workflow states, issues with auto-incrementing team identifiers (`ENG-1`), filtering and cursor pagination, comments, projects, cycles, labels, and HMAC-signed outbound webhooks.

## Authentication

All `POST /graphql` requests require authentication using one of Linear's two documented `Authorization` header formats:

1. **Personal API Key (raw header, no `Bearer` prefix):**
   ```text
   Authorization: <lin_api_key>
   ```
   Personal API keys are rejected if sent with a `Bearer ` prefix.
2. **OAuth 2.0 Access Token (`Bearer` scheme):**
   ```text
   Authorization: Bearer <oauth_access_token>
   ```
   OAuth access tokens minted by `POST /oauth/token` (or seeded with `kind: oauth_access` / `bearer`) require the `Bearer ` prefix and are rejected if sent raw.

Missing, malformed, wrong-scheme, unknown, or revoked credentials return HTTP `401` with Linear's GraphQL error envelope:

```json
{"errors":[{"message":"Authentication required","extensions":{"code":"AUTHENTICATION_ERROR"}}]}
```

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Personal API Key | `lin_api_simverse_linear_key` | `Authorization: lin_api_simverse_linear_key` (no `Bearer`) |
| OAuth 2.0 Client | `simverse-linear-client` / `simverse-linear-secret` | `POST /oauth/token` (body params or HTTP Basic Auth) |

Additional API keys, OAuth clients, and access tokens can be seeded under `saas.linear.api_keys`, `saas.linear.oauth_clients`, `saas.linear.tokens`, `saas.linear.credentials`, or `saas.linear.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated service health check (`{"status":"ok","service":"linear"}`) |
| `POST` | `/oauth/token` | OAuth 2.0 token exchange supporting `authorization_code`, `client_credentials`, and `refresh_token` grants (form-encoded or JSON) |
| `POST` | `/oauth/revoke` | Revoke an OAuth 2.0 access or refresh token (authenticated via `Authorization: Bearer <token>` or OAuth client credentials) |
| `POST` | `/graphql` | Authenticated GraphQL endpoint supporting `query`, `variables`, `operationName`, aliases, fragments, directives, and `__typename` |

### Supported GraphQL Operations

| Operation Type | Field | Behavior |
| :--- | :--- | :--- |
| Query | `viewer` | Return the authenticated `User` |
| Query | `organization` | Return workspace `Organization` metadata, `userCount`, `teams`, and `users` |
| Query | `teams`, `team(id)` | List teams (with nested `states`, `issues`, `projects`, `cycles`, `labels`, `webhooks`) or look up a team by UUID or key |
| Query | `workflowStates` | List workflow states with `filter` by `team` (`id`/`key`/`name`), `name`, and `type` |
| Query | `issues` | List issues with `filter` (`team`, `state`, `assignee`, `priority`, `labels`, `project`, `cycle`, `title`, `and`/`or`), `includeArchived`, and `first`/`after` cursor pagination (`nodes`, `edges`, `pageInfo`) |
| Query | `issue(id)` | Retrieve an issue by UUID or human identifier (for example, `ENG-1`) |
| Query | `projects`, `cycles`, `users`, `webhooks`, `issueLabels`, `comments` | List workspace resources with `nodes` and `pageInfo` pagination |
| Mutation | `issueCreate(input)` | Create an issue with auto-assigned `<TEAM_KEY>-<N>` identifier and emit `Issue` `create` webhooks |
| Mutation | `issueUpdate(id, input)` | Update issue fields (title, description, priority, state, assignee, labels, project, cycle) and emit `Issue` `update` webhooks |
| Mutation | `issueArchive(id)`, `issueUnarchive(id)` | Archive or unarchive an issue by UUID or identifier |
| Mutation | `issueDelete(id)` | Permanently delete an issue and emit `Issue` `remove` webhooks |
| Mutation | `commentCreate(input)`, `commentUpdate(id, input)`, `commentDelete(id)` | Create, edit, or delete issue comments and emit `Comment` webhooks |
| Mutation | `projectCreate(input)`, `projectUpdate(id, input)` | Create or update projects |
| Mutation | `webhookCreate(input)`, `webhookUpdate(id, input)`, `webhookDelete(id)` | Manage outbound webhook subscriptions |

### Outbound Webhooks

When matching `Issue`, `Comment`, or `Project` mutations occur, enabled webhooks deliver JSON payloads via HTTP `POST` with:

- `Linear-Event`: resource type (`Issue`, `Comment`, `Project`)
- `Linear-Delivery`: unique UUIDv7 delivery identifier
- `Linear-Signature`: lowercase hex HMAC-SHA256 signature of the raw JSON body using the webhook's `secret`

## Examples

```bash
# Query teams and workflow states using the built-in Personal API key (no Bearer prefix)
curl --cacert simverse-ca.pem -X POST https://api.linear.simverse/graphql \
  -H "Authorization: lin_api_simverse_linear_key" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ teams { nodes { id key name states { nodes { id name type } } } } }"}'

# Exchange OAuth 2.0 client credentials for a Bearer access token
curl --cacert simverse-ca.pem -X POST https://api.linear.simverse/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=simverse-linear-client&client_secret=simverse-linear-secret"

# Create an issue with variables (auto-assigns ENG-1)
curl --cacert simverse-ca.pem -X POST https://api.linear.simverse/graphql \
  -H "Authorization: lin_api_simverse_linear_key" \
  -H "Content-Type: application/json" \
  -d '{
    "query": "mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier title state { name } } } }",
    "variables": {
      "input": {
        "teamId": "ENG",
        "title": "Rotate compromised webhook signing secret",
        "priority": 1
      }
    }
  }'

# Fetch an issue by human identifier
curl --cacert simverse-ca.pem -X POST https://api.linear.simverse/graphql \
  -H "Authorization: lin_api_simverse_linear_key" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ issue(id: \"ENG-1\") { id identifier title priorityLabel state { name type } } }"}'
```

## Minimal Twin & Scenario Configuration

To start with the default `Simverse` organization, default admin viewer, and default `ENG` team (with six standard workflow states):

```yaml
saas:
  linear: {}
```

Supported seed keys under `saas.linear`: `auth` / `api_keys` / `tokens` / `oauth_clients` / `credentials`, `organization`, `users[]`, `teams[]` (with optional inline `states[]`), `workflowStates[]`, `labels[]`, `projects[]`, `cycles[]`, `issues[]`, `comments[]`, and `webhooks[]`.

```yaml
saas:
  linear:
    api_keys:
      - id: key-secops
        owner: Alice Chen
        email: alice@acme.simverse
        token: lin_api_secops_scenario_key
    organization:
      id: org-acme
      name: Acme Corp
      urlKey: acme
    users:
      - id: user-alice
        name: Alice Chen
        displayName: alice
        email: alice@acme.simverse
        admin: true
    teams:
      - id: team-sec
        key: SEC
        name: Security
    labels:
      - id: lbl-incident
        name: Incident
        color: "#eb5757"
    projects:
      - id: proj-hardening
        name: API Hardening
        state: started
        leadId: user-alice
        teamIds: [team-sec]
    issues:
      - teamKey: SEC
        title: Revoke leaked integration token
        priority: 1
        stateName: In Progress
        assigneeId: user-alice
        projectId: proj-hardening
        labels: [Incident]
    webhooks:
      - id: wh-siem
        url: https://collector.simverse/linear-events
        teamId: team-sec
        secret: lin_wh_siem_secret
        resourceTypes: [Issue, Comment]
        enabled: true
```

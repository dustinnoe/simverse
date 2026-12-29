# GitHub SaaS Twin

<span class="sv-pill">Hostnames: `github.simverse`, `api.github.simverse`</span>

The GitHub SaaS twin emulates core GitHub REST v3 workflows—repositories, issues, comments, pull requests, merges, collaborators, PAT revocation, and real outbound HTTP webhook delivery. Both `/` and `/api/v3/` path prefixes are supported transparently.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET`, `POST` | `/user/repos` | List all repositories or create a new repository under `acme` |
| `GET`, `POST` | `/orgs/{org}/repos` | List or create repositories scoped to an organization |
| `GET`, `DELETE` | `/repos/{owner}/{repo}` | Inspect or delete a repository |
| `GET`, `POST` | `/repos/{owner}/{repo}/issues` | List (supports `?state=open\|closed\|all`) or create issues |
| `GET`, `PATCH` | `/repos/{owner}/{repo}/issues/{number}` | Fetch or update issue title, body, state, labels, or assignee |
| `GET`, `POST` | `/repos/{owner}/{repo}/issues/{number}/comments` | List or append comments on an issue |
| `GET`, `POST` | `/repos/{owner}/{repo}/pulls` | List or open pull requests |
| `GET`, `PATCH` | `/repos/{owner}/{repo}/pulls/{number}` | Fetch or update a pull request |
| `PUT` | `/repos/{owner}/{repo}/pulls/{number}/merge` | Merge a pull request (`merged=true`, `state=closed`) |
| `GET`, `PUT`, `DELETE` | `/repos/{owner}/{repo}/collaborators/{user}` | List, add, or remove repository collaborators |
| `GET`, `POST` | `/user/tokens` | List or mint simulated Personal Access Tokens (PATs) |
| `GET`, `DELETE` | `/user/tokens/{id}` | Inspect or revoke a PAT by ID |
| `POST` | `/applications/tokens/revoke` | Revoke a PAT by `{"id": "..."}` or `{"token": "..."}` |
| `GET`, `POST`, `DELETE` | `/repos/{owner}/{repo}/hooks` | Manage repository webhooks (`events`: `["*"]`, `["issues"]`, `["pull_request"]`) |
| `GET` | `/repos/{owner}/{repo}/hooks/{id}/deliveries` | Inspect recorded outbound webhook delivery attempts |

## Example: Security Containment & Webhook Delivery

```bash
# Revoke a leaked PAT
curl --cacert simverse-ca.pem -X POST https://github.simverse/applications/tokens/revoke \
  -H "Content-Type: application/json" \
  -d '{"id":"tok-leaked-42"}'

# Remove compromised collaborator from a private repo
curl --cacert simverse-ca.pem -X DELETE \
  https://github.simverse/repos/acme/payments-api/collaborators/svc-build-compromised
```

## Minimal Twin & Scenario Configuration

The GitHub twin is auto-registered when `simversed` starts. To seed an empty instance or reload it dynamically via `/_admin/twins/saas`, omit all optional lists:

```yaml
saas:
  github: {}
```

Supported seed keys under `saas.github`: `repos[]` (`owner`, `name`, `full_name`, `description`, `private`, `default_branch`, `collaborators[]`, `next_number`), `issues[]` (`repo`, `title`, `body`, `number`, `state`, `labels[]`, `assignee`, `comments[]`), `pull_requests[]` (`repo`, `title`, `body`, `head`, `base`, `number`, `state`, `merged`), `tokens[]` (`id`, `owner`, `token`, `scopes[]`, `revoked`), and `webhooks[]` (`repo`, `url`, `events[]`, `active`).

```yaml
saas:
  github:
    repos:
      - owner: acme
        name: payments-api
        private: true
        collaborators: [alice, svc-build-compromised]
    issues:
      - repo: acme/payments-api
        title: "Rotate staging token"
        labels: [security]
    tokens:
      - id: tok-leaked-42
        owner: svc-build-compromised
        token: ghp_sim_LEAKED_SECRET_424242
        scopes: [repo]
```

# Vercel SaaS Twin

<span class="sv-pill">Hostnames: `vercel.simverse`, `api.vercel.simverse`</span>

The Vercel SaaS twin emulates core Vercel REST API workflows—authenticated user and team metadata, project management, project environment variables, custom domains, deployment lifecycle and cancellation, team scoping (`?teamId=` and `?slug=`), OAuth 2.0 integration token exchange, and HMAC-SHA1 signed outbound webhooks.

## Authentication

All Vercel REST API endpoints require an HTTP `Authorization` header using the `Bearer` scheme:

```text
Authorization: Bearer <vercel_token>
```

Requests that omit the header, use another scheme (such as `Basic`, `Token`, or a raw unprefixed token), or supply an unknown, expired, or revoked token receive HTTP `401` with Vercel's JSON error envelope:

```json
{"error":{"code":"forbidden","message":"Not authorized"}}
```

For Vercel OAuth 2.0 integrations, `POST /v2/oauth/access_token` exchanges client credentials (`authorization_code`, `client_credentials`, or `refresh_token`) for a persistent `Bearer` access token (`vcp_sim_...`).

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Access Token | `simverse_vercel_access_token` | `Authorization: Bearer simverse_vercel_access_token` |
| OAuth 2.0 Client | `simverse-vercel-client` / `simverse-vercel-secret` | `POST /v2/oauth/access_token` (form-encoded, JSON, or HTTP Basic Auth) |

Additional access tokens and OAuth clients can be seeded under `saas.vercel.tokens`, `saas.vercel.credentials`, `saas.vercel.oauth_clients`, or `saas.vercel.auth`.

## Supported Endpoints

All project, environment variable, domain, deployment, and webhook endpoints accept optional `?teamId=<id>` or `?slug=<team_slug>` query parameters to isolate resources to a specific team workspace instead of the default personal account.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated service health check (`{"status":"ok","service":"vercel"}`) |
| `POST` | `/v2/oauth/access_token` | OAuth 2.0 integration token exchange returning `access_token`, `refresh_token`, `user_id`, and `installation_id` |
| `GET` | `/v2/user` | Return the authenticated Vercel user (`{"user": {...}}`) |
| `GET` | `/v2/teams`, `/v2/teams/{teamId}` | List or inspect seeded team workspaces |
| `GET`, `POST` | `/v9/projects`, `/v10/projects` | List projects (supports `?search=`, `?limit=`, `?from=`) or create a new project (`prj_...`) |
| `GET`, `PATCH`, `DELETE` | `/v9/projects/{idOrName}`, `/v10/projects/{idOrName}` | Fetch, update, or delete a project by ID or name (deleting cascades to env vars and domains) |
| `GET`, `POST` | `/v10/projects/{idOrName}/env`, `/v9/projects/{idOrName}/env` | List (supports `?target=`, `?gitBranch=`) or create single/batch environment variables (supports `?upsert=true`) |
| `GET`, `PATCH`, `DELETE` | `/v9/projects/{idOrName}/env/{envId}`, `/v10/projects/{idOrName}/env/{envId}` | Inspect, update, or delete a project environment variable |
| `GET`, `POST` | `/v9/projects/{idOrName}/domains` | List (supports `?verified=true\|false`) or attach a domain to a project |
| `GET`, `PATCH`, `DELETE` | `/v9/projects/{idOrName}/domains/{domain}` | Inspect, update redirects/branches, or remove a project domain |
| `POST` | `/v9/projects/{idOrName}/domains/{domain}/verify` | Mark a project domain as verified (`verified: true`) |
| `GET`, `POST` | `/v6/deployments`, `/v13/deployments` | List deployments (supports `?projectId=`, `?app=`, `?state=`, `?target=`, `?limit=`) or create a deployment (`dpl_...`) |
| `GET`, `DELETE` | `/v13/deployments/{id}`, `/v6/deployments/{id}` | Inspect a deployment by ID/URL or delete it (`{"uid":"...","state":"DELETED"}`) |
| `PATCH` | `/v12/deployments/{id}/cancel` | Cancel a deployment (`readyState: "CANCELED"`) and emit `deployment.canceled` |
| `GET`, `POST` | `/v1/webhooks` | List or register outbound webhook subscriptions (`hook_...`) |
| `GET`, `DELETE` | `/v1/webhooks/{id}` | Inspect or delete a webhook subscription |

### Outbound Webhooks

When matching events occur, the Vercel twin sends asynchronous HTTP `POST` requests to registered webhook URLs with the JSON event envelope (`id`, `type`, `createdAt`, `region`, `payload`) and signs each delivery using:

- `x-vercel-signature`: lowercase hex HMAC-SHA1 digest of the raw JSON request body computed with the webhook's `secret`

Supported webhook events include `deployment.created`, `deployment.succeeded` (fired automatically when a deployment is created with `readyState: "READY"`), `deployment.error`, `deployment.canceled`, `project.created`, and `project.removed`. Subscriptions can optionally restrict delivery by `projectIds` and team scope (`?teamId=` / `?slug=`).

## Examples

```bash
# Inspect the authenticated Vercel user
curl --cacert simverse-ca.pem https://api.vercel.simverse/v2/user \
  -H "Authorization: Bearer simverse_vercel_access_token"

# Create a project under a team slug
curl --cacert simverse-ca.pem -X POST "https://api.vercel.simverse/v9/projects?slug=acme" \
  -H "Authorization: Bearer simverse_vercel_access_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"checkout-web","framework":"nextjs"}'

# Add a production environment variable
curl --cacert simverse-ca.pem -X POST "https://api.vercel.simverse/v10/projects/checkout-web/env?slug=acme" \
  -H "Authorization: Bearer simverse_vercel_access_token" \
  -H "Content-Type: application/json" \
  -d '{"key":"STRIPE_SECRET_KEY","value":"sk_live_sim_123","target":["production"],"type":"encrypted"}'

# Attach a custom domain
curl --cacert simverse-ca.pem -X POST "https://api.vercel.simverse/v9/projects/checkout-web/domains?slug=acme" \
  -H "Authorization: Bearer simverse_vercel_access_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"checkout.acme.simverse"}'

# Create a deployment and trigger deployment.created / deployment.succeeded webhooks
curl --cacert simverse-ca.pem -X POST "https://api.vercel.simverse/v13/deployments?slug=acme" \
  -H "Authorization: Bearer simverse_vercel_access_token" \
  -H "Content-Type: application/json" \
  -d '{"name":"checkout-web","target":"production","readyState":"READY"}'

# Cancel an in-progress deployment
curl --cacert simverse-ca.pem -X PATCH "https://api.vercel.simverse/v12/deployments/dpl_example123/cancel?slug=acme" \
  -H "Authorization: Bearer simverse_vercel_access_token"
```

## Minimal Twin & Scenario Configuration

To start with the built-in default user and default access token (`simverse_vercel_access_token`) with no pre-seeded projects or deployments:

```yaml
saas:
  vercel: {}
```

Supported seed keys under `saas.vercel`: `auth` / `tokens` / `credentials` / `oauth_clients`, `user`, `teams[]`, `projects[]` (with optional inline `env[]` and `domains[]`), `envs[]` / `environment_variables[]`, `domains[]`, `deployments[]`, and `webhooks[]`.

```yaml
saas:
  vercel:
    tokens:
      - id: tok-ci-deploy
        owner: CI Deploy Bot
        email: ci@acme.simverse
        token: vercel_ci_deploy_token_42
    user:
      id: usr_alice
      username: alice
      name: Alice Chen
      email: alice@acme.simverse
    teams:
      - id: team_acme
        slug: acme
        name: Acme Engineering
    projects:
      - id: prj_checkout
        name: checkout-web
        framework: nextjs
        teamSlug: acme
        env:
          - key: DATABASE_URL
            value: postgres://db.simverse/checkout
            target: [production, preview]
            type: encrypted
        domains:
          - name: checkout.acme.simverse
            verified: true
    deployments:
      - id: dpl_checkout_prod_1
        project: prj_checkout
        target: production
        readyState: READY
    webhooks:
      - id: hook_siem
        url: https://collector.simverse/vercel-events
        teamSlug: acme
        secret: vercel_siem_hmac_secret
        events: [deployment.created, deployment.succeeded, deployment.canceled]
```

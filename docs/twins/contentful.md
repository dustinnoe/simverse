# Contentful SaaS Twin

<span class="sv-pill">Hostnames: `contentful.simverse`, `api.contentful.simverse`, `cdn.contentful.simverse`, `preview.contentful.simverse`</span>

The Contentful SaaS twin emulates Contentful's three host-scoped API surfaces—the **Content Management API (CMA)**, the **Content Delivery API (CDA)**, and the **Content Preview API (CPA)**—along with optimistic version locking (`X-Contentful-Version`), draft-versus-published snapshot isolation, entry/asset archival, query filtering and ordering, and HMAC-SHA256 signed outbound webhooks.

## Authentication

Contentful enforces distinct token types and credential passing rules depending on which API hostname receives the request:

| API Surface | Hostname(s) | Accepted Credential Passing | Token Kind | Access Mode |
| :--- | :--- | :--- | :--- | :--- |
| **Content Management API (CMA)** | `api.contentful.simverse`, `contentful.simverse` | `Authorization: Bearer <cma_token>` only | `cma` (`CFPAT-...`) | Read/write drafts, published & archived resources |
| **Content Delivery API (CDA)** | `cdn.contentful.simverse` | `Authorization: Bearer <cda_token>` **or** `?access_token=<cda_token>` | `cda` | Read-only; **published** content only |
| **Content Preview API (CPA)** | `preview.contentful.simverse` | `Authorization: Bearer <cpa_token>` **or** `?access_token=<cpa_token>` | `cpa` | Read-only; drafts & published content |

Using a token on the wrong surface (such as sending a CDA token to CMA, or a CMA token to CDA), using `?access_token=` on CMA, sending an unsupported `Authorization` scheme, or supplying a missing, unknown, expired, or revoked token returns HTTP `401` with Contentful's documented error envelope:

```json
{
  "sys": {
    "type": "Error",
    "id": "AccessTokenInvalid"
  },
  "message": "The access token you sent could not be found or is invalid."
}
```

Write requests (`POST`, `PUT`, `DELETE`) sent to the read-only `cdn.contentful.simverse` or `preview.contentful.simverse` hosts return HTTP `405 Method Not Allowed` with `sys.id: "MethodNotAllowed"`.

### Built-in Default Credentials

| Credential Type | Token Value | Usage |
| :--- | :--- | :--- |
| CMA Personal Access Token | `CFPAT-simverse-cma-token` | `Authorization: Bearer CFPAT-simverse-cma-token` against `api.contentful.simverse` or `contentful.simverse` |
| CDA Delivery Token | `simverse-cda-delivery-token` | `Authorization: Bearer simverse-cda-delivery-token` or `?access_token=simverse-cda-delivery-token` against `cdn.contentful.simverse` |
| CPA Preview Token | `simverse-cpa-preview-token` | `Authorization: Bearer simverse-cpa-preview-token` or `?access_token=simverse-cpa-preview-token` against `preview.contentful.simverse` |
| Default Webhook Signing Secret | `simverse-contentful-webhook-secret` | Verifies `X-Contentful-Signature` (lowercase hex HMAC-SHA256) when a webhook does not set a custom `secret` |

Additional tokens can be seeded via `saas.contentful.cma_tokens`, `saas.contentful.cda_tokens`, `saas.contentful.cpa_tokens`, `saas.contentful.credentials` (with explicit `kind: cma|cda|cpa`), `saas.contentful.tokens`, or nested under `saas.contentful.auth`.

## Supported Endpoints

All environment-scoped routes also accept the shorthand form omitting `/environments/{env}` (for example, `/spaces/{spaceId}/entries`), which targets the `master` environment automatically.

| Method | Path | Surface(s) | Behavior |
| :--- | :--- | :--- | :--- |
| `GET` | `/`, `/health` | All (unauthenticated) | Health check (`{"status":"ok","service":"contentful"}`) |
| `GET` | `/users/me` | CMA | Return authenticated user profile |
| `GET`, `POST` | `/spaces` | CMA | List spaces or create a new space (auto-creates its `master` environment) |
| `GET`, `PUT`, `DELETE` | `/spaces/{spaceId}` | CMA (all), CDA/CPA (`GET`) | Fetch, update (`X-Contentful-Version`), or delete a space |
| `GET`, `POST` | `/spaces/{spaceId}/environments` | CMA | List or create environments inside a space |
| `GET`, `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}` | CMA | Fetch, upsert, or delete a specific environment |
| `GET`, `POST` | `/spaces/{spaceId}/environments/{env}/content_types` | CMA (`GET`/`POST`), CDA/CPA (`GET`) | List or create content types (CDA returns published content types only) |
| `GET`, `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/content_types/{id}` | CMA (all), CDA/CPA (`GET`) | Fetch, update (`X-Contentful-Version` enforced on existing resources -> `409 VersionMismatch`), or delete a content type |
| `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/content_types/{id}/published` | CMA | Publish (`X-Contentful-Version` required) or unpublish a content type |
| `GET`, `POST` | `/spaces/{spaceId}/environments/{env}/entries` | CMA (`GET`/`POST`), CDA/CPA (`GET`) | List entries (`content_type`, `sys.id`, `fields.<name>`, `query`, `locale`, `order`, `skip`, `limit`) or create a draft entry (requires `X-Contentful-Content-Type` header) |
| `GET`, `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/entries/{id}` | CMA (all), CDA/CPA (`GET`) | Fetch, update (`X-Contentful-Version` enforced), or delete an entry |
| `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/entries/{id}/published` | CMA | Publish (`X-Contentful-Version` required; snapshots published fields for CDA) or unpublish an entry; fires webhooks |
| `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/entries/{id}/archived` | CMA | Archive (hides from CDA and CPA) or unarchive an entry; fires webhooks |
| `GET`, `POST` | `/spaces/{spaceId}/environments/{env}/assets` | CMA (`GET`/`POST`), CDA/CPA (`GET`) | List assets (`mimetype_group`, `fields.<name>`, `locale`, `order`, `skip`, `limit`) or create a draft asset |
| `GET`, `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/assets/{id}` | CMA (all), CDA/CPA (`GET`) | Fetch, update (`X-Contentful-Version` enforced), or delete an asset |
| `PUT` | `/spaces/{spaceId}/environments/{env}/assets/{id}/files/{locale}/process` | CMA | Finalize an uploaded asset file and generate a delivery URL (`204 No Content`) |
| `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/assets/{id}/published` | CMA | Publish (`X-Contentful-Version` required) or unpublish an asset; fires webhooks |
| `PUT`, `DELETE` | `/spaces/{spaceId}/environments/{env}/assets/{id}/archived` | CMA | Archive or unarchive an asset |
| `GET`, `POST` | `/spaces/{spaceId}/webhook_definitions` | CMA | List or register space webhook definitions |
| `GET`, `PUT`, `DELETE` | `/spaces/{spaceId}/webhook_definitions/{id}` | CMA | Fetch, update (`X-Contentful-Version` enforced), or delete a webhook definition |
| `GET` | `/spaces/{spaceId}/webhook_definitions/{id}/calls` | CMA | Inspect recorded outbound webhook delivery attempts |

### Optimistic Locking & Draft/Published Visibility

- **Optimistic concurrency (`X-Contentful-Version`)**: Updating an existing resource via `PUT` or publishing via `PUT .../published` requires an `X-Contentful-Version` header matching `sys.version`. Supplying a missing or stale version returns HTTP `409 Conflict` with `sys.id: "VersionMismatch"`.
- **Snapshot isolation**: Publishing an entry or asset snapshots its `fields` for the CDA. Subsequent CMA `PUT` edits update the draft immediately visible on CMA and CPA (`preview.contentful.simverse`), while CDA (`cdn.contentful.simverse`) continues serving the last published snapshot until the resource is republished or unpublished.
- **Locale flattening on CDA/CPA**: CDA and CPA return fields flattened to the requested `?locale=` (defaulting to `en-US`) with `sys.locale` populated, or full locale maps when `?locale=*` is passed.

### Outbound Webhooks

Webhook definitions subscribe to Contentful topics such as `Entry.publish`, `Entry.unpublish`, `Entry.archive`, `Asset.publish`, `ContentType.publish`, or wildcards (`Entry.*`, `*.publish`, `*.*`). Matching transitions asynchronously `POST` the resource JSON with Contentful's documented headers:

- `Content-Type: application/vnd.contentful.management.v1+json`
- `X-Contentful-Topic`: `ContentManagement.<Entity>.<Action>` (for example, `ContentManagement.Entry.publish`)
- `X-Contentful-Webhook-Name`: webhook definition name
- `X-Contentful-CRN`: resource CRN (`crn:contentful:::content:spaces/{space}/environments/{env}/...`)
- `X-Contentful-Timestamp`: Unix epoch milliseconds
- `X-Contentful-Signed-Headers`: sorted list of signed header names
- `X-Contentful-Signature`: lowercase hex HMAC-SHA256 digest of the raw JSON payload

## Examples

```bash
# 1. Create a Space via CMA (automatically creates the "master" environment)
curl --cacert simverse-ca.pem -X POST https://api.contentful.simverse/spaces \
  -H "Authorization: Bearer CFPAT-simverse-cma-token" \
  -H "Content-Type: application/json" \
  -d '{"id":"acme-site","name":"Acme Website"}'

# 2. Create and publish a Content Type
curl --cacert simverse-ca.pem -X PUT \
  https://api.contentful.simverse/spaces/acme-site/environments/master/content_types/blogPost \
  -H "Authorization: Bearer CFPAT-simverse-cma-token" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Blog Post",
    "displayField": "title",
    "fields": [
      {"id": "title", "name": "Title", "type": "Symbol", "required": true}
    ]
  }'

curl --cacert simverse-ca.pem -X PUT \
  https://api.contentful.simverse/spaces/acme-site/environments/master/content_types/blogPost/published \
  -H "Authorization: Bearer CFPAT-simverse-cma-token" \
  -H "X-Contentful-Version: 1"

# 3. Create a draft Entry (requires X-Contentful-Content-Type)
curl --cacert simverse-ca.pem -X POST \
  https://api.contentful.simverse/spaces/acme-site/environments/master/entries \
  -H "Authorization: Bearer CFPAT-simverse-cma-token" \
  -H "X-Contentful-Content-Type: blogPost" \
  -H "Content-Type: application/json" \
  -d '{"fields":{"title":{"en-US":"Hello Simverse"}}}'

# 4. Preview drafts on CPA (returns the draft entry) vs CDA (returns 0 published entries)
curl --cacert simverse-ca.pem \
  "https://preview.contentful.simverse/spaces/acme-site/environments/master/entries?access_token=simverse-cpa-preview-token"

curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer simverse-cda-delivery-token" \
  "https://cdn.contentful.simverse/spaces/acme-site/environments/master/entries?content_type=blogPost"

# 5. Publish the entry (using its current sys.version) so it appears on CDA
curl --cacert simverse-ca.pem -X PUT \
  https://api.contentful.simverse/spaces/acme-site/environments/master/entries/<entry-id>/published \
  -H "Authorization: Bearer CFPAT-simverse-cma-token" \
  -H "X-Contentful-Version: 1"
```

## Minimal Twin & Scenario Configuration

To start with an empty Contentful instance and built-in CMA/CDA/CPA credentials:

```yaml
saas:
  contentful: {}
```

Supported seed keys under `saas.contentful`: `auth` / `credentials` / `tokens` / `cma_tokens` / `cda_tokens` / `cpa_tokens`, `spaces[]` (with optional inline `environments[]`), `environments[]`, `content_types[]`, `entries[]`, `assets[]`, and `webhooks[]` (or `webhook_definitions[]`).

```yaml
saas:
  contentful:
    cma_tokens:
      - CFPAT-acme-editorial-bot
    cda_tokens:
      - acme-prod-delivery-token
    cpa_tokens:
      - acme-staging-preview-token
    spaces:
      - id: acme-site
        name: Acme Marketing
        environments:
          - id: staging
            name: Staging
    content_types:
      - space_id: acme-site
        environment_id: master
        id: blogPost
        name: Blog Post
        displayField: title
        published: true
        fields:
          - id: title
            name: Title
            type: Symbol
            required: true
    entries:
      - space_id: acme-site
        id: welcome-post
        content_type: blogPost
        published: true
        fields:
          title:
            en-US: Welcome to Acme
      - space_id: acme-site
        id: q4-draft
        content_type: blogPost
        published: false
        fields:
          title:
            en-US: Q4 Product Launch (Draft)
    assets:
      - space_id: acme-site
        id: hero-banner
        published: true
        fields:
          title:
            en-US: Hero Banner
          file:
            en-US:
              url: //images.ctfassets.net/acme-site/hero-banner/hero.png
              fileName: hero.png
              contentType: image/png
    webhooks:
      - space_id: acme-site
        name: Static Site Rebuild
        url: https://ci.simverse/hooks/contentful
        topics:
          - Entry.publish
          - Entry.unpublish
        secret: acme-contentful-webhook-secret
```

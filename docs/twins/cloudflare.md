# Cloudflare SaaS Twin

<span class="sv-pill">Hostnames: `cloudflare.simverse`, `api.cloudflare.simverse`</span>

The Cloudflare SaaS twin emulates the Cloudflare REST API v4 (`/client/v4/*`)—scoped user and account API tokens with immediate revocation, DNS zones and cache purging, DNS record management, IP Access Rules, WAF Rulesets, Workers KV storage, and Alerting v3 outbound webhooks. All JSON endpoints return Cloudflare's standard response envelope (`success`, `errors`, `messages`, `result`, and `result_info`).

## Authentication

All `/client/v4/*` endpoints require authentication using one of Cloudflare's two documented authentication schemes:

1. **Scoped API Token (recommended):** `Authorization: Bearer <api_token>`
2. **Global API Key:** `X-Auth-Email: <email>` **and** `X-Auth-Key: <global_api_key>` (both headers must be present)

Requests that omit credentials, send an unsupported `Authorization` scheme (such as `Basic` or `Token`), pass a Global API Key as a Bearer token, send only one of `X-Auth-Email` / `X-Auth-Key`, or present an unknown, disabled, expired, or revoked token receive `401 Unauthorized` with Cloudflare's authentication error envelope:

```json
{
  "success": false,
  "errors": [
    {
      "code": 10000,
      "message": "Authentication error"
    }
  ],
  "messages": [],
  "result": null
}
```

### Built-in Default Credentials

| Credential | Header(s) | Default Value |
| :--- | :--- | :--- |
| Scoped API Token | `Authorization: Bearer <token>` | `cf_simverse_api_token` (ID: `cf000000000000000000000000000001`) |
| Global API Key Email | `X-Auth-Email` | `admin@acme.simverse` |
| Global API Key Secret | `X-Auth-Key` | `simverse_cf_global_key` |
| Default Account ID | Path parameter `{account_id}` | `0123456789abcdef0123456789abcdef` (`Acme Corp`) |

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/client/v4/user/tokens/verify` | Verify the presented API token and return its active status |
| `GET`, `POST` | `/client/v4/user/tokens` | List user API tokens or mint a new scoped API token (returns plaintext `value` once) |
| `GET`, `PUT`, `DELETE` | `/client/v4/user/tokens/{id}` | Inspect, update/disable, or immediately revoke and delete a user API token |
| `GET`, `POST` | `/client/v4/accounts/{account_id}/tokens` | List or mint account-scoped API tokens |
| `GET`, `PUT`, `DELETE` | `/client/v4/accounts/{account_id}/tokens/{id}` | Inspect, update, or immediately revoke an account-scoped API token |
| `GET` | `/client/v4/accounts` | List Cloudflare accounts (`GET /client/v4/accounts/{account_id}` for details) |
| `GET`, `POST` | `/client/v4/zones` | List zones (`?name=`, `?status=`, `?page=`, `?per_page=`) or create a zone |
| `GET`, `PATCH`, `DELETE` | `/client/v4/zones/{zone_id}` | Inspect, update (`paused`, `status`, `type`, `development_mode`), or cascade-delete a zone |
| `POST` | `/client/v4/zones/{zone_id}/purge_cache` | Purge cached assets via `purge_everything`, `files`, `tags`, `hosts`, or `prefixes` |
| `GET`, `POST` | `/client/v4/zones/{zone_id}/dns_records` | List DNS records (`?type=`, `?name=`, `?content=`, `?proxied=`) or create a record |
| `GET`, `PUT`, `PATCH`, `DELETE` | `/client/v4/zones/{zone_id}/dns_records/{record_id}` | Inspect, replace, partially update, or delete a DNS record |
| `GET`, `POST` | `/client/v4/zones/{zone_id}/firewall/access_rules/rules` | List or create IP Access Rules (`mode`: `block`, `challenge`, `whitelist`, `js_challenge`, `managed_challenge`; `configuration.target`: `ip`, `ip6`, `ip_range`, `asn`, `country`) |
| `GET`, `PATCH`, `DELETE` | `/client/v4/zones/{zone_id}/firewall/access_rules/rules/{id}` | Inspect, update, or remove a zone IP Access Rule |
| `GET`, `POST` | `/client/v4/zones/{zone_id}/rulesets` | List or create WAF Rulesets (`kind`, `phase`, `rules[]`) |
| `GET`, `PUT`, `DELETE` | `/client/v4/zones/{zone_id}/rulesets/{ruleset_id}` | Inspect, replace rules (incrementing `version`), or delete a ruleset |
| `POST`, `PATCH`, `DELETE` | `/client/v4/zones/{zone_id}/rulesets/{ruleset_id}/rules` | Append, patch (`/{rule_id}`), or remove individual rules inside a ruleset |
| `GET` | `/client/v4/zones/{zone_id}/rulesets/phases/{phase}/entrypoint` | Fetch the zone entrypoint ruleset for a phase (such as `http_request_firewall_custom`) |
| `GET`, `POST` | `/client/v4/accounts/{account_id}/storage/kv/namespaces` | List or create Workers KV namespaces (`GET`/`PUT`/`DELETE` on `/{ns_id}`) |
| `GET`, `PUT`, `DELETE` | `/client/v4/accounts/{account_id}/storage/kv/namespaces/{ns_id}/values/{key}` | Read raw value bytes (`GET`), write raw or multipart value+metadata (`PUT`, supports `?expiration=` and `?expiration_ttl=`), or delete a KV entry |
| `GET` | `/client/v4/accounts/{account_id}/storage/kv/namespaces/{ns_id}/keys` | List non-expired KV keys with `?prefix=`, `?limit=`, and `?cursor=` pagination |
| `GET`, `POST`, `PUT`, `DELETE` | `/client/v4/accounts/{account_id}/alerting/v3/destinations/webhooks` | Manage Alerting v3 outbound webhook destinations (`/{id}` for single-item operations) |

!!! info "Workers KV Raw Values & Outbound Webhooks"
    Matching Cloudflare's real API, `GET .../storage/kv/namespaces/{ns_id}/values/{key}` returns the raw stored bytes and `Content-Type` header directly rather than wrapping the value in the JSON envelope, while missing or expired keys return `404` with the standard JSON error envelope. When Alerting v3 webhook destinations are configured on an account, state changes (zone, DNS, firewall, ruleset, cache purge, and token events) dispatch asynchronous HTTP `POST` notifications with `cf-webhook-auth: <secret>` and `X-Cloudflare-Signature-256: sha256=<hmac>`.

## Examples: Auth, Zones, DNS, WAF & Workers KV

```bash
# Verify the default Scoped API Token
curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer cf_simverse_api_token" \
  https://api.cloudflare.simverse/client/v4/user/tokens/verify

# Create a zone using the built-in Global API Key
curl --cacert simverse-ca.pem -X POST \
  -H "X-Auth-Email: admin@acme.simverse" \
  -H "X-Auth-Key: simverse_cf_global_key" \
  -H "Content-Type: application/json" \
  -d '{"name":"acme.simverse","type":"full"}' \
  https://api.cloudflare.simverse/client/v4/zones

# Create a proxied A record and purge zone cache
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer cf_simverse_api_token" \
  -H "Content-Type: application/json" \
  -d '{"type":"A","name":"api","content":"198.51.100.10","proxied":true,"ttl":1}' \
  https://api.cloudflare.simverse/client/v4/zones/<zone_id>/dns_records

curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer cf_simverse_api_token" \
  -H "Content-Type: application/json" \
  -d '{"purge_everything":true}' \
  https://api.cloudflare.simverse/client/v4/zones/<zone_id>/purge_cache

# Block an abusive IP with a zone IP Access Rule
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer cf_simverse_api_token" \
  -H "Content-Type: application/json" \
  -d '{"mode":"block","configuration":{"target":"ip","value":"203.0.113.42"},"notes":"Blocked during incident containment"}' \
  https://api.cloudflare.simverse/client/v4/zones/<zone_id>/firewall/access_rules/rules

# Write and read a Workers KV key
curl --cacert simverse-ca.pem -X PUT \
  -H "Authorization: Bearer cf_simverse_api_token" \
  -H "Content-Type: application/json" \
  -d '{"maintenance":false}' \
  https://api.cloudflare.simverse/client/v4/accounts/0123456789abcdef0123456789abcdef/storage/kv/namespaces/<ns_id>/values/site_config

curl --cacert simverse-ca.pem \
  -H "Authorization: Bearer cf_simverse_api_token" \
  https://api.cloudflare.simverse/client/v4/accounts/0123456789abcdef0123456789abcdef/storage/kv/namespaces/<ns_id>/values/site_config

# Immediately revoke a leaked API token
curl --cacert simverse-ca.pem -X DELETE \
  -H "X-Auth-Email: admin@acme.simverse" \
  -H "X-Auth-Key: simverse_cf_global_key" \
  https://api.cloudflare.simverse/client/v4/user/tokens/tok-leaked-cf-01
```

## Minimal Twin & Scenario Configuration

To start an empty Cloudflare twin with only the built-in default credentials and account:

```yaml
saas:
  cloudflare: {}
```

Supported seed keys under `saas.cloudflare`: `auth` / `credentials[]` / `tokens[]` / `api_keys[]`, `accounts[]`, `zones[]` (with optional nested `dns_records[]`, `access_rules[]`, and `rulesets[]`), top-level `dns_records[]`, `access_rules[]`, `rulesets[]`, `kv_namespaces[]` (with optional `values` map or list), and `webhooks[]`.

```yaml
saas:
  cloudflare:
    tokens:
      - id: tok-leaked-cf-01
        name: CI Deploy Token
        token: cf_leaked_ci_token_9911
        owner: ci-bot@acme.simverse
    api_keys:
      - email: secops@acme.simverse
        key: secops_cf_global_key_01
    zones:
      - id: z0000000000000000000000000000001
        name: acme.simverse
        status: active
        dns_records:
          - type: A
            name: api
            content: 198.51.100.10
            proxied: true
            ttl: 1
          - type: TXT
            name: "@"
            content: "v=spf1 include:_spf.acme.simverse ~all"
            ttl: 300
        access_rules:
          - mode: block
            notes: Known scanner block
            configuration:
              target: ip
              value: 203.0.113.42
        rulesets:
          - name: Custom WAF Rules
            kind: zone
            phase: http_request_firewall_custom
            rules:
              - action: block
                expression: '(http.request.uri.path contains "/wp-login.php")'
                description: Block WordPress probes
    kv_namespaces:
      - id: kv000000000000000000000000000001
        title: edge-config
        values:
          feature_flags: '{"waf_strict":true}'
    webhooks:
      - name: SIEM Webhook
        url: https://siem.acme.simverse/hooks/cloudflare
        secret: cf_siem_webhook_secret
```

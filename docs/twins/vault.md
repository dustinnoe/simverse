# HashiCorp Vault SaaS Twin

<div class="sv-banner" markdown="1">
The HashiCorp Vault twin (`internal/twins/saas/vault`) emulates Vault's HTTP API v1 control plane across **System (`/v1/sys/*`)**, **Token & AppRole Auth (`/v1/auth/*`)**, **KV v2 Secrets (`/v1/secret/*`)**, **PKI X.509 Certificate Authority (`/v1/pki/*`)**, and **Transit AES-256-GCM Encryption-as-a-Service (`/v1/transit/*`)**.
</div>

<span class="sv-pill">Hostnames: `vault.simverse`, `secrets.simverse`</span> <span class="sv-pill">Default Root Token: `hvs.simverse-root-token`</span> <span class="sv-pill">Default Unseal Key: `simverse-unseal-key`</span>

All mutable state—tokens, AppRoles, seal state, KV v2 secret versions, the auto-initialized ECDSA P-256 root CA, issued and revoked X.509 certificates, and versioned AES-256-GCM transit keyrings—is persisted through Simverse's unified `store.RecordRepository` under the `vault` namespace so snapshots, reloads, and resets stay consistent.

## Authentication & Seal Mechanics

Vault separates **transport seal state** from **caller authentication**:

1. **Seal / Unseal Gate**: When Vault is sealed via `POST /v1/sys/seal`, its in-memory encryption barrier is locked. Every secrets engine and auth endpoint returns HTTP `503 Service Unavailable` with `{"errors":["Vault is sealed"]}` until an operator supplies a valid unseal key to `POST /v1/sys/unseal`. Only `GET /v1/sys/health` (returning `503` while sealed and `200` when active), `GET /v1/sys/seal-status`, and `POST /v1/sys/unseal` remain reachable while sealed.
2. **Token Authentication**: When unsealed, authenticated endpoints accept a Vault service token via either header:
   - `X-Vault-Token: <token>`
   - `Authorization: Bearer <token>`
3. **Unauthenticated Endpoints**: `GET /v1/sys/health`, `GET /v1/sys/seal-status`, `POST /v1/sys/unseal`, `GET /v1/pki/ca/pem` (when unsealed), and `POST /v1/auth/approle/login` (when unsealed) do not require a token header.

Requests missing a token or presenting an unknown, expired, or revoked token receive HTTP `403 Forbidden` with Vault's standard error envelope:

```json
{"errors":["permission denied"]}
```

### Built-in Default Credentials

| Credential Type | Default Value | Usage |
| :--- | :--- | :--- |
| Root Token | `hvs.simverse-root-token` | `X-Vault-Token: hvs.simverse-root-token` or `Authorization: Bearer hvs.simverse-root-token` |
| AppRole `role_id` | `simverse-role-id` | `POST /v1/auth/approle/login` |
| AppRole `secret_id` | `simverse-secret-id` | `POST /v1/auth/approle/login` |
| Unseal Key | `simverse-unseal-key` | `POST /v1/sys/unseal` (`{"key": "simverse-unseal-key"}`) |

Custom root tokens, service tokens, AppRoles, and unseal keys can be seeded via scenario YAML under `saas.vault`.

## Supported Endpoints

### System (`/v1/sys/*`)

| Method | Path | Auth | Behavior |
| :--- | :--- | :--- | :--- |
| `GET`, `HEAD` | `/v1/sys/health` | No | Returns `200 OK` when active or `503 Service Unavailable` when sealed |
| `GET` | `/v1/sys/seal-status` | No | Returns Shamir seal state (`initialized`, `sealed`, `t`, `n`, `progress`, `version`) |
| `POST`, `PUT` | `/v1/sys/seal` | Yes | Seals Vault (`204 No Content`), blocking all engine requests with `503` and emitting telemetry |
| `POST`, `PUT` | `/v1/sys/unseal` | No | Unseals Vault using a valid unseal `key`, returning updated seal status and emitting telemetry |
| `GET` | `/v1/sys/mounts` | Yes | Lists mounted engines (`secret/` KV v2, `pki/`, `transit/`, `sys/`) |

### Authentication (`/v1/auth/*`)

| Method | Path | Auth | Behavior |
| :--- | :--- | :--- | :--- |
| `POST` | `/v1/auth/approle/login` | No | Exchanges `role_id` + `secret_id` for a persistent Vault `auth.client_token` |
| `POST` | `/v1/auth/token/create` | Yes | Mints a new token with optional `policies`, `ttl`, `display_name`, and `meta` |
| `GET` | `/v1/auth/token/lookup-self` | Yes | Returns metadata (`accessor`, `policies`, `ttl`, `display_name`, `entity_id`) for the caller's token |
| `POST` | `/v1/auth/token/revoke` | Yes | Permanently revokes `{"token": "..."}` (`204 No Content`) and emits telemetry |
| `POST` | `/v1/auth/token/revoke-self` | Yes | Revokes the caller's own token (`204 No Content`) and emits telemetry |

### KV v2 Secrets Engine (`/v1/secret/*`)

KV v2 stores every write as an immutable version (`metadata.version` increments monotonically) and distinguishes soft deletion (recoverable via `undelete`) from cryptographic destruction (`destroy` wipes secret data permanently).

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/v1/secret/data/{path...}` | Read latest version (or `?version=N`); returns `404` if soft-deleted or destroyed |
| `POST`, `PUT` | `/v1/secret/data/{path...}` | Write new version (`{"data": {...}, "options": {"cas": N}}`); emits telemetry |
| `DELETE` | `/v1/secret/data/{path...}` | Soft-delete the latest version (`204 No Content`) |
| `POST` | `/v1/secret/delete/{path...}` | Soft-delete specific `{"versions": [1, 2]}` |
| `POST` | `/v1/secret/undelete/{path...}` | Restore soft-deleted `{"versions": [1, 2]}` |
| `POST` | `/v1/secret/destroy/{path...}` | Permanently wipe data for `{"versions": [1]}` (or all versions if omitted) and emit telemetry |
| `GET`, `LIST` | `/v1/secret/metadata/{path...}` | Read version history metadata, or list immediate child keys when using `LIST` or `?list=true` |
| `DELETE` | `/v1/secret/metadata/{path...}` | Permanently remove all versions and metadata for `{path}` and emit telemetry |

### PKI Secrets Engine (`/v1/pki/*`)

The PKI engine auto-initializes a persisted ECDSA P-256 Root CA (`CN=Simverse Vault Root CA`) and mints real X.509 certificates signed by that CA. Issued leaf certificates verify cryptographically against the certificate served at `/v1/pki/ca/pem`.

| Method | Path | Auth | Behavior |
| :--- | :--- | :--- | :--- |
| `GET` | `/v1/pki/ca/pem` | No | Downloads the raw PEM-encoded Root CA certificate |
| `POST`, `PUT` | `/v1/pki/issue/{role}` | Yes | Mints a real X.509 leaf cert and private key PEM for `common_name`, optional `alt_names`, `ip_sans`, `ttl`, and `key_type` (`ec` or `rsa`); emits telemetry |
| `POST`, `PUT` | `/v1/pki/revoke` | Yes | Marks `{"serial_number": "..."}` as revoked, returning `revocation_time`, and emits telemetry |
| `GET`, `LIST` | `/v1/pki/certs` | Yes | Lists issued certificate serial numbers (`?list=true` or `LIST`) |
| `GET` | `/v1/pki/cert/{serial}` | Yes | Reads certificate PEM and revocation status (`serial` or `ca`) |

### Transit Secrets Engine (`/v1/transit/*`)

Transit provides Encryption-as-a-Service using real AES-256-GCM authenticated encryption with random 96-bit nonces and Vault's versioned ciphertext envelope (`vault:v<version>:<base64>`). Rotating a key creates a new version for future encryptions while retaining older key versions so previously encrypted ciphertexts continue to decrypt cleanly.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `POST`, `PUT` | `/v1/transit/keys/{name}` | Creates a named AES-256-GCM keyring (idempotent if already present) |
| `GET` | `/v1/transit/keys/{name}` | Returns key metadata and version timestamps (never exposes raw key bytes) |
| `GET`, `LIST` | `/v1/transit/keys` | Lists transit key names (`?list=true` or `LIST`) |
| `POST`, `PUT` | `/v1/transit/keys/{name}/rotate` | Generates a new 256-bit key version and increments `latest_version` |
| `POST`, `PUT` | `/v1/transit/encrypt/{name}` | Encrypts base64 `plaintext` (with optional base64 `context` AAD) into `vault:v<ver>:<base64>` |
| `POST`, `PUT` | `/v1/transit/decrypt/{name}` | Authenticates and decrypts `vault:v<ver>:<base64>` back to base64 `plaintext` |
| `POST`, `PUT` | `/v1/transit/rewrap/{name}` | Re-encrypts ciphertext under `latest_version` without returning plaintext |

## Telemetry Events

The Vault twin implements `core.TelemetryAware` and publishes `core.TelemetryEvent` records (`source: "vault"`, `category: "security"`, `protocol: "https"`) to Simverse's `TelemetryBus` on security-sensitive control-plane actions:

- **Seal / Unseal**: `action: "seal"` (`critical`) and `action: "unseal"` (`warn`)
- **Token Revocations**: `action: "token_revoke"` and `action: "token_revoke_self"` (`warn`)
- **KV v2 Mutations**: `action: "secret_write"` (`info`), `action: "secret_delete"` (`warn`), and `action: "secret_destroy"` (`warn`)
- **PKI Operations**: `action: "pki_issue"` (`info`) and `action: "pki_revoke"` (`warn`)

## Examples

```bash
# 1. Authenticate via AppRole to obtain a short-lived service token
curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/auth/approle/login \
  -H "Content-Type: application/json" \
  -d '{"role_id": "simverse-role-id", "secret_id": "simverse-secret-id"}'

# 2. Write and read a versioned KV v2 secret
curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/secret/data/prod/database \
  -H "X-Vault-Token: hvs.simverse-root-token" \
  -H "Content-Type: application/json" \
  -d '{"data": {"username": "app", "password": "s3cr3t-value"}}'

curl --cacert simverse-ca.pem \
  -H "X-Vault-Token: hvs.simverse-root-token" \
  https://vault.simverse/v1/secret/data/prod/database

# 3. Download the PKI Root CA and issue a signed leaf certificate
curl --cacert simverse-ca.pem https://vault.simverse/v1/pki/ca/pem -o vault-ca.pem

curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/pki/issue/web-servers \
  -H "X-Vault-Token: hvs.simverse-root-token" \
  -H "Content-Type: application/json" \
  -d '{"common_name": "api.simverse", "alt_names": "www.simverse", "ttl": "72h"}'

# 4. Create a Transit key, encrypt data, rotate the key, and decrypt
curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/transit/keys/payments \
  -H "X-Vault-Token: hvs.simverse-root-token"

curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/transit/encrypt/payments \
  -H "X-Vault-Token: hvs.simverse-root-token" \
  -H "Content-Type: application/json" \
  -d '{"plaintext": "aGVsbG8tdmF1bHQ="}'

curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/transit/keys/payments/rotate \
  -H "X-Vault-Token: hvs.simverse-root-token"

# 5. Emergency seal and unseal
curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/sys/seal \
  -H "X-Vault-Token: hvs.simverse-root-token"

curl --cacert simverse-ca.pem -X POST https://vault.simverse/v1/sys/unseal \
  -H "Content-Type: application/json" \
  -d '{"key": "simverse-unseal-key"}'
```

## Minimal Twin & Scenario Configuration

To start with the built-in root token, AppRole, unseal key, and auto-initialized PKI CA (see [Scenarios](../operate/scenarios.md)):

```yaml
saas:
  vault: {}
```

Supported seed keys under `saas.vault`: `root_token`, `unseal_key` / `unseal_keys[]`, `sealed`, `tokens[]`, `approles[]`, `auth` (`root_token`, `tokens[]`, `approles[]`), `secrets` (map of `path: {key: val}` or list of `{path, data}`), `transit_keys[]`, and `pki_certs[]`.

```yaml
saas:
  vault:
    root_token: hvs.acme-ops-root
    unseal_key: acme-shamir-unseal-key
    tokens:
      - token: hvs.ci-deploy-token
        display_name: github-actions
        policies:
          - ci-deploy
        ttl: 24h
    approles:
      - role_name: payments-api
        role_id: payments-role-id
        secret_id: payments-secret-id
        policies:
          - default
          - payments-read
        token_ttl: 3600
    secrets:
      prod/database:
        host: db01.corp.simverse
        username: payments_app
        password: initial-db-password
      prod/stripe:
        api_key: sk_live_acme_001
    transit_keys:
      - name: customer-pii
        type: aes256-gcm96
    pki_certs:
      - role: internal-services
        common_name: payments.internal.simverse
        alt_names:
          - billing.internal.simverse
```

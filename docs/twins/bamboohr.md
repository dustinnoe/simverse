# BambooHR SaaS Twin

<span class="sv-pill">Hostnames: `bamboohr.simverse`, `api.bamboohr.simverse`</span>

The BambooHR SaaS twin emulates the BambooHR REST API v1 (`/api/gateway.php/{companyDomain}/v1/...` as well as the shorthand `/v1/...` alias)—covering employee directory and profile lifecycle management, incremental change polling (`/v1/employees/changed`), time-off requests and approval workflows, who's-out calendar queries, OAuth 2.0 token issuance, and HMAC-SHA256 signed outbound webhooks.

## Authentication

All routes under `/api/gateway.php/{companyDomain}/v1/...` and `/v1/...` enforce BambooHR's two documented authentication schemes:

1. **API Key over HTTP Basic Auth** *(standard BambooHR API authentication)*:
   ```text
   Authorization: Basic base64("<api_key>:x")
   ```
   Pass the API key as the HTTP Basic username and any placeholder string (commonly `x`) as the password.
2. **OAuth 2.0 Bearer Token**:
   ```text
   Authorization: Bearer <oauth_access_token>
   ```

Requests with missing credentials, an unsupported scheme (such as `X-API-Key` or `Authorization: Token`), a mismatched credential type (such as sending an API key as a Bearer token or an OAuth access token as HTTP Basic), or an unknown, expired, or revoked credential receive HTTP `401 Unauthorized` with `WWW-Authenticate: Basic realm="BambooHR"`, `X-BambooHR-Error-Message`, and a JSON error envelope:

```json
{"error":"Unauthorized","message":"Invalid or missing authentication credentials.","errors":[{"error":"Unauthorized","message":"Invalid or missing authentication credentials."}]}
```

Dynamic OAuth 2.0 access and refresh tokens can be minted via `POST /token.php` (for example, `POST /token.php?request=token`), `POST /oauth/token`, or `POST /api/gateway.php/{companyDomain}/oauth/token`, supporting `authorization_code`, `client_credentials`, and `refresh_token` grants.

### Built-in Default Credentials

| Credential Type | Value / Credentials | Usage |
| :--- | :--- | :--- |
| Basic API Key | `simverse_bamboohr_api_key` / `x` | `curl -u "simverse_bamboohr_api_key:x"` |
| OAuth 2.0 Bearer Token | `simverse_bamboohr_oauth_token` | `Authorization: Bearer simverse_bamboohr_oauth_token` |
| OAuth 2.0 Client | `simverse-bamboohr-client` / `simverse-bamboohr-secret` | `POST /token.php?request=token` (`client_id` / `client_secret`) |

Additional credentials can be seeded under `saas.bamboohr.api_keys`, `saas.bamboohr.tokens`, `saas.bamboohr.oauth_clients`, `saas.bamboohr.credentials`, or `saas.bamboohr.auth`.

## Supported Endpoints

All API v1 endpoints below are served under both `/api/gateway.php/{companyDomain}/v1/...` and `/v1/...`.

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health probe (`{"service":"simverse-bamboohr","status":"ok","api_version":"v1"}`) |
| `POST` | `/token.php`, `/oauth/token`, `/api/gateway.php/{companyDomain}/oauth/token` | RFC 6749 OAuth 2.0 token endpoint (`authorization_code`, `client_credentials`, `refresh_token`) |
| `GET` | `/v1/employees/directory` | Return the company directory (`{"fields":[...],"employees":[...]}`); supports optional `?status=` and `?department=` filters |
| `POST` | `/v1/employees/` | Create a new employee (`firstName` and `lastName` required); returns `201 Created` with `Location` header containing the new employee ID and dispatches `employee.created` webhooks |
| `GET` | `/v1/employees/{id}` | Retrieve an employee's requested fields via `?fields=firstName,lastName,workEmail,department,jobTitle,status,...` |
| `POST` | `/v1/employees/{id}` | Update employee fields (including `status`: `Active`\|`Inactive` and `terminationDate`) and dispatch `employee.updated` webhooks |
| `GET` | `/v1/employees/changed` | Return employees inserted or updated since `?since=<RFC3339>` (supports optional `?type=inserted\|updated\|deleted`) |
| `GET` | `/v1/time_off/requests` | List time-off requests; filterable by `start`, `end`, `employeeId`, `status`, `type`, and `id` |
| `PUT` | `/v1/employees/{id}/time_off/request` | Create a time-off request for an employee (defaults to `status: "requested"`) |
| `PUT` | `/v1/time_off/requests/{requestId}/status` | Transition a time-off request status to `approved`, `denied`, `canceled`, or `superseded` (with optional manager `note`) |
| `GET` | `/v1/time_off/whos_out` | Return approved time-off requests and company holidays overlapping `?start=YYYY-MM-DD&end=YYYY-MM-DD` (defaults to today through +14 days) |
| `GET`, `POST` | `/v1/webhooks/` | List configured webhooks (`{"webhooks":[...]}`) or create a webhook (returns `privateKey` in the `201 Created` response) |
| `GET`, `PUT`, `DELETE` | `/v1/webhooks/{id}` | Inspect, update, or delete a webhook subscription |
| `GET` | `/v1/webhooks/{id}/log` | Inspect recorded outbound delivery attempts for a webhook |
| `GET` | `/v1/meta/fields` | Return the catalog of standard BambooHR employee fields |
| `GET` | `/v1/meta/time_off/types` | Return configured time-off categories (`Vacation`, `Sick`, `Personal`, `Bereavement`, `Parental Leave`) |

!!! info "Outbound Webhook Signatures"
    When employees are created (`employee.created`) or updated (`employee.updated`), matching active webhooks receive an asynchronous HTTP `POST` JSON payload containing the changed employee record(s). Each delivery includes `X-BambooHR-Timestamp` (Unix timestamp string) and `X-BambooHR-Signature`, computed as lowercase hex `HMAC-SHA256(privateKey, rawBody + timestamp)` matching BambooHR's webhook verification specification.

## Examples

```bash
# List the employee directory using BambooHR HTTP Basic Auth (<api_key>:x)
curl --cacert simverse-ca.pem \
  -u "simverse_bamboohr_api_key:x" \
  -H "Accept: application/json" \
  https://api.bamboohr.simverse/api/gateway.php/acme/v1/employees/directory

# Create a new employee and inspect the Location header
curl --cacert simverse-ca.pem -i -X POST \
  -u "simverse_bamboohr_api_key:x" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  https://api.bamboohr.simverse/api/gateway.php/acme/v1/employees/ \
  -d '{
    "firstName": "Alice",
    "lastName": "Mercer",
    "workEmail": "alice@acme.simverse",
    "department": "Security",
    "jobTitle": "Security Engineer"
  }'

# Offboard an employee using OAuth 2.0 Bearer auth (triggers employee.updated webhook)
curl --cacert simverse-ca.pem -X POST \
  -H "Authorization: Bearer simverse_bamboohr_oauth_token" \
  -H "Content-Type: application/json" \
  https://api.bamboohr.simverse/api/gateway.php/acme/v1/employees/101 \
  -d '{
    "status": "Inactive",
    "terminationDate": "2026-12-30"
  }'

# Poll recently changed employees since a timestamp
curl --cacert simverse-ca.pem -G \
  -u "simverse_bamboohr_api_key:x" \
  -H "Accept: application/json" \
  https://api.bamboohr.simverse/api/gateway.php/acme/v1/employees/changed \
  --data-urlencode "since=2026-12-29T00:00:00Z"

# Submit and approve a time-off request, then query Who's Out
curl --cacert simverse-ca.pem -X PUT \
  -u "simverse_bamboohr_api_key:x" \
  -H "Content-Type: application/json" \
  https://api.bamboohr.simverse/api/gateway.php/acme/v1/employees/101/time_off/request \
  -d '{
    "start": "2026-07-01",
    "end": "2026-07-03",
    "timeOffTypeId": "1",
    "notes": [{"from": "employee", "note": "Summer PTO"}]
  }'

curl --cacert simverse-ca.pem -X PUT \
  -u "simverse_bamboohr_api_key:x" \
  -H "Content-Type: application/json" \
  https://api.bamboohr.simverse/api/gateway.php/acme/v1/time_off/requests/1/status \
  -d '{"status": "approved", "note": "Approved"}'

curl --cacert simverse-ca.pem \
  -u "simverse_bamboohr_api_key:x" \
  "https://api.bamboohr.simverse/api/gateway.php/acme/v1/time_off/whos_out?start=2026-07-01&end=2026-07-10"
```

## Minimal Twin & Scenario Configuration

To start an empty BambooHR twin with the built-in API key (`simverse_bamboohr_api_key`) and OAuth 2.0 credentials:

```yaml
saas:
  bamboohr: {}
```

Supported seed keys under `saas.bamboohr`: `company_domain`, `auth` / `api_keys[]` / `tokens[]` / `oauth_clients[]` / `credentials[]`, `employees[]`, `time_off_requests[]`, `holidays[]`, and `webhooks[]`.

```yaml
saas:
  bamboohr:
    company_domain: acme
    api_keys:
      - bhr_acme_hris_sync_key
    employees:
      - id: "101"
        firstName: Alice
        lastName: Mercer
        workEmail: alice@acme.simverse
        department: Security
        jobTitle: Staff Security Engineer
        status: Active
      - id: "102"
        firstName: Bob
        lastName: Contractor
        workEmail: bob@acme.simverse
        department: IT
        jobTitle: Systems Administrator
        status: Active
    time_off_requests:
      - id: "1"
        employeeId: "101"
        start: "2026-07-01"
        end: "2026-07-03"
        status: approved
        timeOffTypeId: "1"
    holidays:
      - id: "1"
        name: Independence Day
        start: "2026-07-04"
        end: "2026-07-04"
    webhooks:
      - id: "1"
        name: Identity Offboarding Trigger
        url: https://soar.simverse/hooks/bamboohr
        format: json
        monitorFields: [status, terminationDate]
        postFields:
          firstName: First name
          lastName: Last name
          workEmail: Work email
          status: Status
          terminationDate: Termination date
        privateKey: acme_bamboohr_webhook_secret
```

# ServiceNow SaaS Twin

<div class="sv-banner" markdown="1">
The ServiceNow SaaS twin (`internal/twins/saas/servicenow`) emulates ServiceNow ITSM, Change Management, and the Enterprise CMDB across the **Table API** (`/api/now/table/{tableName}`), **Aggregate / Stats API** (`/api/now/stats/{tableName}`), and **OAuth 2.0 Token Endpoint** (`/oauth_token.do`), with `sysparm_query` filtering, automatic task numbering, CMDB class inheritance, persistent SQLite/PostgreSQL storage, and live audit telemetry.
</div>

<span class="sv-pill">Hostnames: `servicenow.simverse`, `snow.simverse`</span>
<span class="sv-pill">Telemetry: `audit` events on `TelemetryBus`</span>

## Authentication

All `/api/now/*` endpoints enforce ServiceNow authentication via either **HTTP Basic Auth** or an **OAuth 2.0 Bearer Token**. Dynamic Bearer access and refresh tokens can also be minted at `POST /oauth_token.do` using `grant_type=password`, `grant_type=client_credentials`, or `grant_type=refresh_token` (form-encoded or JSON, with client credentials in the request body or HTTP Basic Auth header).

Requests to `/api/now/*` with missing, malformed, unknown, expired, or revoked credentials return HTTP `401 Unauthorized` with ServiceNow's standard error envelope:

```json
{
  "error": {
    "message": "User Not Authenticated",
    "detail": "Required to provide Auth information"
  },
  "status": "failure"
}
```

### Built-in Default Credentials

| Credential Type | Default Value | Usage |
| :--- | :--- | :--- |
| HTTP Basic Auth | `admin` / `simverse` | `Authorization: Basic ...` or `curl -u admin:simverse` |
| Static Bearer Token | `simverse-snow-token` | `Authorization: Bearer simverse-snow-token` |
| OAuth 2.0 Client | `simverse-snow-client` / `simverse-snow-secret` | `POST /oauth_token.do` (`client_id` / `client_secret`) |

Additional credentials can be seeded under `saas.servicenow.basic_credentials` (or `basic_auth`), `saas.servicenow.tokens`, `saas.servicenow.oauth_clients`, `saas.servicenow.credentials`, or nested under `saas.servicenow.auth`.

## Supported Endpoints

| Method | Path | Behavior |
| :--- | :--- | :--- |
| `GET` | `/`, `/health` | Unauthenticated health check (`{"status":"ok","service":"servicenow"}`) |
| `POST` | `/oauth_token.do` | OAuth 2.0 token issuance (`password`, `client_credentials`, `refresh_token`) |
| `GET` | `/api/now/table/{tableName}` | List records with `sysparm_query`, `sysparm_limit`, `sysparm_offset`, `sysparm_fields`, and `X-Total-Count` response header (`{"result": [...]}`) |
| `POST` | `/api/now/table/{tableName}` | Create a record (`201 Created` `{"result": {...}}`), generating a 32-hex `sys_id`, UTC timestamps, and automatic task numbering |
| `GET` | `/api/now/table/{tableName}/{sys_id}` | Fetch a single record by `sys_id` (supports `sysparm_fields`; returns `404` error envelope if absent) |
| `PATCH`, `PUT` | `/api/now/table/{tableName}/{sys_id}` | Update record fields, increment `sys_mod_count`, update `sys_updated_on`/`sys_updated_by`, and auto-populate `resolved_at`/`closed_at` on incident transitions |
| `DELETE` | `/api/now/table/{tableName}/{sys_id}` | Delete a record (`204 No Content`, or `404` if absent) |
| `GET` | `/api/now/stats/{tableName}` | Aggregate record counts (`sysparm_count=true`, optional `sysparm_query` and `sysparm_group_by`) |

### Automatic Task Numbering

When `POST /api/now/table/{tableName}` omits `number`, the twin assigns the next sequential number in ServiceNow's 7-digit zero-padded format:

| Table | Prefix | Starting Number | Example |
| :--- | :--- | :--- | :--- |
| `incident` | `INC` | `10001` | `INC0010001` *(baseline seeds `INC0010001`–`INC0010002`)* |
| `change_request` | `CHG` | `30001` | `CHG0030001` *(baseline seeds `CHG0030001`)* |
| `problem` | `PRB` | `40001` | `PRB0040001` |
| `sc_request` | `REQ` | `10001` | `REQ0010001` |

### `sysparm_query` Encoded Query Grammar

The Table API and Stats API evaluate ServiceNow `^`-delimited encoded queries (`AND` predicates, optional `^OR` clauses, `^EQ` terminator, and `^ORDERBY<field>` / `^ORDERBYDESC<field>` sorting):

| Operator | Example | Behavior |
| :--- | :--- | :--- |
| `=` | `priority=1` | Case-insensitive equality |
| `!=` | `state!=6` | Case-insensitive inequality |
| `LIKE` | `short_descriptionLIKEfirewall` | Case-insensitive substring match |
| `STARTSWITH` | `numberSTARTSWITHINC` | Case-insensitive prefix match |
| `ENDSWITH` | `fqdnENDSWITH.simverse` | Case-insensitive suffix match |
| `IN` / `NOT IN` | `priorityIN1,2` | Comma-separated membership test |
| `ISEMPTY` / `ISNOTEMPTY` | `assigned_toISNOTEMPTY` | Empty / non-empty field check |

### CMDB Table Inheritance

Configuration Items stored under any `cmdb_ci_*` subclass (such as `cmdb_ci_server` or `cmdb_ci_netgear`) are stored with their concrete `sys_class_name` and automatically roll up into the parent `cmdb_ci` table. Querying `/api/now/table/cmdb_ci` or `/api/now/stats/cmdb_ci` returns all CIs across every subclass, while querying `/api/now/table/cmdb_ci_server` returns only records with `sys_class_name=cmdb_ci_server`.

## Pre-Seeded Baseline Tables

On startup or after `Reset`, the twin bootstraps realistic enterprise ITSM and CMDB records:

| Table | Baseline Count | Summary |
| :--- | :--- | :--- |
| `incident` | 2 | `INC0010001` (P2 BGP flap on `fw01`), `INC0010002` (P1 anomalous Kerberos TGS requests on `dc01`) |
| `change_request` | 1 | `CHG0030001` (PAN-OS firmware upgrade on `fw01`, `approval=requested`) |
| `cmdb_ci` (`cmdb_ci_server` + `cmdb_ci_netgear`) | 4 | `dc01.corp.simverse` (`10.10.1.10`), `app01.prod.simverse` (`10.10.2.20`), `fw01.net.simverse` (`10.10.0.1`), `sw01.net.simverse` (`10.10.0.2`) |
| `sys_user` | 3 | `admin`, `alice.mercer` (Lead SOC Analyst), `bob.chen` (Senior Network Engineer) |
| `sys_user_group` | 2 | `Network Operations`, `Security Operations` |

## Audit Telemetry

The ServiceNow twin implements `core.TelemetryAware` and publishes structured `core.TelemetryEvent` records (`source: "servicenow"`, `category: "audit"`) to Simverse's `TelemetryBus` on:

- **Incident creation** (`action: "incident.created"`, `severity: "warn"` for P1/P2 or `"info"` otherwise)
- **Incident resolution** (`action: "incident.resolved"` when `state` transitions to `6` / `resolved` or `7` / `closed`)
- **Change approvals** (`action: "change.approved"` or `"change.rejected"` when `approval` changes)
- **CMDB mutations** (`action: "cmdb.created"`, `"cmdb.updated"`, `"cmdb.deleted"` on `cmdb_ci` or any `cmdb_ci_*` table)

## Examples

```bash
# List open P1/P2 incidents with field projection and X-Total-Count header
curl -i --cacert simverse-ca.pem -u admin:simverse \
  "https://servicenow.simverse/api/now/table/incident?sysparm_query=state!=6^priorityIN1,2&sysparm_fields=sys_id,number,short_description,priority,state"

# Create a new incident using the default Bearer token
curl --cacert simverse-ca.pem -X POST https://snow.simverse/api/now/table/incident \
  -H "Authorization: Bearer simverse-snow-token" \
  -H "Content-Type: application/json" \
  -d '{
    "short_description": "Primary database replication lag above 30s",
    "impact": "1",
    "urgency": "2",
    "priority": "2",
    "category": "database"
  }'

# Mint an OAuth 2.0 Bearer token using password grant
curl --cacert simverse-ca.pem -X POST https://servicenow.simverse/oauth_token.do \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password&client_id=simverse-snow-client&client_secret=simverse-snow-secret&username=admin&password=simverse"

# Approve the baseline change request (emits change.approved audit telemetry)
curl --cacert simverse-ca.pem -X PATCH https://servicenow.simverse/api/now/table/change_request/50000000000000000000000000000001 \
  -u admin:simverse \
  -H "Content-Type: application/json" \
  -d '{"approval": "approved", "state": "-2"}'

# Count production CMDB CIs via the Stats API
curl --cacert simverse-ca.pem -u admin:simverse \
  "https://servicenow.simverse/api/now/stats/cmdb_ci?sysparm_count=true&sysparm_query=environment=production"
```

## Minimal Twin & Scenario Configuration

To run with the built-in default credentials and pre-seeded ITSM/CMDB baseline:

```yaml
saas:
  servicenow: {}
```

Supported seed keys under `saas.servicenow`: `auth` / `basic_credentials` / `tokens` / `oauth_clients` / `credentials`, `replace` *(boolean; set `true` to omit baseline records)*, `incidents[]` (or `incident[]`), `change_requests[]` (or `change_request[]`), `problems[]`, `sc_requests[]`, `cmdb_ci[]`, `cmdb_ci_server[]`, `cmdb_ci_netgear[]`, `sys_user[]` (or `users[]`), `sys_user_group[]` (or `groups[]`), and `tables` *(map of arbitrary table names to row lists)*.

```yaml
saas:
  servicenow:
    basic_credentials:
      - username: soar_svc
        password: soar-lab-password
    tokens:
      - soc-automation-bearer-token
    incidents:
      - number: INC0010099
        short_description: "Unauthorized AWS IAM key creation detected"
        priority: "1"
        state: "1"
        category: security
    cmdb_ci_server:
      - name: db01.prod.simverse
        fqdn: db01.prod.simverse
        ip_address: 10.10.2.30
        os: Ubuntu 24.04 LTS
        environment: production
```

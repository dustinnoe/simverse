# Database, Search & Cache Twin (`database`)

<div class="sv-banner" markdown="1">
The Database, Search & Cache twin (`internal/twins/devices/database`) simulates relational databases, in-memory key-value caches, and search clusters across real native wire protocols—**PostgreSQL Wire Protocol v3** (`:5432/tcp`), **MySQL Protocol v10** (`:3306/tcp`), **Redis RESP2** (`:6379/tcp`), **Elasticsearch REST API** (`:9200/http`), **Microsoft SQL Server TDS** (`:1433/tcp`), and **HTTPS Admin Status** (`:443/https`).
</div>

<span class="sv-pill">Vendor: `database`</span>
<span class="sv-pill">Default Profile: `postgres`</span>
<span class="sv-pill">Telemetry Category: `database`</span>

All state mutations—created tables, inserted or deleted SQL rows, Redis strings/hashes/lists, and Elasticsearch indices/documents—are persisted in the shared Simverse store (`device:<id>`) and immediately reflected across both the native wire protocol and the `:443/https` inspection API.

## Built-In Profiles

Select the emulated data store using `config.profile`. Each profile activates only the native protocol port for that engine plus the `:443/https` admin status listener.

| Profile | Emulated Engine | Default Version | Active Ports | Default Credentials | Default Auth |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `postgres` *(default)* | PostgreSQL | `16.4` | `:5432/tcp`, `:443/https` | `postgres` / `simverse` | Required |
| `mysql` | MySQL Community Server | `8.0.39` | `:3306/tcp`, `:443/https` | `root` / `simverse` | Required |
| `redis` | Redis | `7.4.1` | `:6379/tcp`, `:443/https` | `default` / *(none)* | Open unless `password` set |
| `elasticsearch` | Elasticsearch | `8.15.2` | `:9200/http`, `:443/https` | `elastic` / *(none)* | Optional Basic Auth |
| `mssql` | Microsoft SQL Server 2022 | `16.0.1000` | `:1433/tcp`, `:443/https` | `sa` / `simverse` | Required |

## Protocols & Ports

| Protocol | Port / Transport | Supported Wire Operations |
| :--- | :--- | :--- |
| **PostgreSQL v3** | `:5432/tcp` | `SSLRequest` (`80877103` → `'N'`), `StartupMessage` (`0x00030000`), `AuthenticationCleartextPassword` (`'R'`/`'p'`), `ParameterStatus` (`'S'`), `BackendKeyData` (`'K'`), `ReadyForQuery` (`'Z'`), Simple Query (`'Q'`) returning `RowDescription` (`'T'`), `DataRow` (`'D'`), and `CommandComplete` (`'C'`), plus `Terminate` (`'X'`). |
| **MySQL v10** | `:3306/tcp` | Initial Handshake v10 (`server_version`, `connection_id`, capability flags, `mysql_native_password`), `HandshakeResponse41` (`mysql_native_password` SHA-1 scramble or open auth), `COM_PING` (`0x0E`), `COM_INIT_DB` (`0x02`), `COM_QUERY` (`0x03`) with full column-count/column-def/EOF/row/EOF result sets, and `COM_QUIT` (`0x01`). |
| **Redis RESP2** | `:6379/tcp` | RESP2 array and inline command parsing: `PING`, `ECHO`, `AUTH`, `INFO`, `GET`, `SET`, `DEL`, `EXISTS`, `KEYS`, `INCR`, `DECR`, `INCRBY`, `DECRBY`, `HSET`, `HGET`, `HGETALL`, `LPUSH`, `RPUSH`, `LRANGE`, `LLEN`, `TYPE`, `CONFIG GET`, `DBSIZE`, `FLUSHALL`, `FLUSHDB`, and `QUIT`. |
| **Elasticsearch REST** | `:9200/http`, `:443/https` | `GET /`, `GET /_cluster/health`, `GET /_cat/indices`, `PUT/GET/HEAD/DELETE /{index}`, `PUT/POST/GET/DELETE /{index}/_doc/{id}`, and `GET/POST /{index}/_search` (`match`, `term`, `terms`, `bool`, `query_string`, `?q=`), with optional HTTP Basic Auth. |
| **MSSQL TDS** | `:1433/tcp` | MS-TDS Pre-Login (`0x12`) returning a valid Pre-Login response (`0x04`) advertising SQL Server 2022 (`16.0.1000`), plus TDS7 Login (`0x10`) error token (`18456`) handling. |
| **HTTPS Admin Status** | `:443/https` | HTML status summary (`/`), health probe (`/healthz`), and JSON inspection endpoints (`/status`, `/api/v1/status`, `/api/v1/tables`, `/api/v1/keys`, `/api/v1/indices`). |
| **SNMPv1/v2c** *(optional)* | `:161/udp` | Disabled by default; when enabled via `config.snmp.enabled: true`, responds with MIB-II system identity. |

## Minimal Scenario YAML

Declare one or more database, search, or cache twins in a scenario file (see [Scenarios](../operate/scenarios.md)):

```yaml
devices:
  - id: pg01
    vendor: database
    ip: 10.10.3.10
    hostname: pg01.net.simverse
    config:
      profile: postgres
      database: billing
      username: postgres
      password: simverse
      tables:
        invoices:
          columns: [id, customer, amount, status]
          rows:
            - { id: "101", customer: "acme", amount: "2500.00", status: "paid" }

  - id: cache01
    vendor: database
    ip: 10.10.3.11
    hostname: cache01.net.simverse
    config:
      profile: redis
      password: cache-secret
      redis_keys:
        feature:dark_mode: "enabled"

  - id: search01
    vendor: database
    ip: 10.10.3.12
    hostname: search01.net.simverse
    config:
      profile: elasticsearch
      cluster_name: corp-search
      username: elastic
      password: changeme
```

## Configuration Options (`config`)

All keys under `config` are optional and inherit defaults from the selected `profile`.

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `profile` | `string` | `postgres` | Built-in engine profile: `postgres`, `mysql`, `redis`, `elasticsearch`, or `mssql`. |
| `hostname` | `string` | Short device hostname | Reported in Elasticsearch node name, SNMP `sysName`, and HTTPS status page. |
| `version` | `string` | Profile default | Overrides the advertised server version (`16.4`, `8.0.39`, `7.4.1`, `8.15.2`, `16.0.1000`). |
| `version_banner` | `string` | Profile default | Overrides the full banner returned by `SELECT version()` / `@@version`. |
| `database` | `string` | Profile default | Default SQL database name (`appdb` for PostgreSQL/MySQL, `master` for MSSQL). |
| `databases` | `[]string` | Profile default | List of databases reported by MySQL `SHOW DATABASES`. |
| `cluster_name` | `string` | `simverse-es` | Cluster name returned by Elasticsearch `GET /` and `GET /_cluster/health`. |
| `username` / `password` | `string` | Profile default | Authentication credentials for PostgreSQL, MySQL, Redis `AUTH`, Elasticsearch Basic Auth, and MSSQL. |
| `auth_required` | `bool` | Profile default | Explicitly enable or disable authentication (`false` enables open/passwordless access). |
| `tables` | `map[string]object` | Seeded profile tables | Initial SQL tables keyed by table name, each specifying `columns` (`[]string`) and `rows` (`[]map`). |
| `redis_keys` | `map[string]string` | Seeded profile strings | Initial Redis string keys. |
| `redis_hashes` | `map[string]map` | Seeded profile hashes | Initial Redis hash keys (`key -> {field: value}`). |
| `redis_lists` | `map[string][]string` | Seeded profile lists | Initial Redis list keys. |
| `indices` | `map[string]map` | Seeded profile indices | Initial Elasticsearch indices (`index -> {doc_id: { ... }}`). |
| `services` | `object` | Profile defaults | Per-protocol boolean overrides: `postgres`, `mysql`, `redis`, `elasticsearch`, `mssql`, `https`, `snmp`. |
| `snmp` | `object` | Disabled | Optional SNMPv1/v2c overrides (`enabled`, `community`, `sys_descr`, `sys_object_id`, `sys_location`, `sys_contact`). |
| `tls.appliance_cert` | `bool` | `false` | Serve a self-signed certificate on `:443` instead of the Simverse Root CA. |

## Wire Protocols & Examples

### PostgreSQL v3 (`:5432/tcp`)

The PostgreSQL listener speaks the native v3 frontend/backend protocol, declining `SSLRequest` cleanly (`'N'`) before authenticating with `AuthenticationCleartextPassword` and serving Simple Query (`'Q'`) statements against persisted tables and virtual catalog views (`pg_tables`, `information_schema.tables`).

```bash
# Connect with psql (SSL disabled) and inspect tables
PGPASSWORD=simverse psql "host=10.10.3.10 port=5432 dbname=appdb user=postgres sslmode=disable" \
  -c "SELECT version();" \
  -c "SELECT tablename FROM pg_tables WHERE schemaname = 'public';" \
  -c "CREATE TABLE incidents (id INT, title TEXT);" \
  -c "INSERT INTO incidents (id, title) VALUES (1, 'High CPU');" \
  -c "SELECT * FROM incidents;"
```

### MySQL Protocol v10 (`:3306/tcp`)

The MySQL listener initiates connections with a Handshake v10 packet advertising `mysql_native_password`, validates the client's `HandshakeResponse41` scramble (or allows open access when `auth_required: false`), and serves `COM_PING`, `COM_QUERY`, and `COM_QUIT`.

```bash
# Query version, databases, and tables using the standard mysql client
mysql -h 10.10.3.10 -P 3306 -u root -psimverse --ssl-mode=DISABLED appdb \
  -e "SELECT VERSION(); SHOW DATABASES; SHOW TABLES; SELECT * FROM users;"
```

### Redis RESP2 (`:6379/tcp`)

The Redis listener accepts both RESP2 multibulk arrays (`*N\r\n...`) and inline commands, supporting strings, hashes, lists, configuration inspection, and administrative commands.

```bash
# Authenticate and exercise strings, hashes, lists, and key inspection
redis-cli -h 10.10.3.11 -p 6379 -a cache-secret <<'EOF'
PING
INFO server
SET deploy:sha "9c4e1a2"
GET deploy:sha
INCR stats:requests
HSET session:2001 user "carol" role "sre"
HGETALL session:2001
LPUSH queue:alerts "disk-90pct"
LRANGE queue:alerts 0 -1
CONFIG GET maxmemory*
DBSIZE
EOF
```

### Elasticsearch REST (`:9200/http`)

The Elasticsearch handler serves cluster discovery, health, `_cat/indices`, index lifecycle, document CRUD, and `_search` filtering (`match`, `term`, `terms`, `bool`, and `?q=`).

```bash
# Inspect cluster identity and health
curl -u elastic:changeme http://10.10.3.12:9200/
curl -u elastic:changeme http://10.10.3.12:9200/_cluster/health
curl -u elastic:changeme "http://10.10.3.12:9200/_cat/indices?v"

# Create an index, index a document, search, and delete the index
curl -u elastic:changeme -X PUT http://10.10.3.12:9200/security-events
curl -u elastic:changeme -X PUT http://10.10.3.12:9200/security-events/_doc/evt-1 \
  -H "Content-Type: application/json" \
  -d '{"severity":"critical","source":"fw01","message":"suspicious outbound beacon"}'
curl -u elastic:changeme -X POST http://10.10.3.12:9200/security-events/_search \
  -H "Content-Type: application/json" \
  -d '{"query":{"match":{"message":"beacon"}}}'
curl -u elastic:changeme -X DELETE http://10.10.3.12:9200/security-events
```

### Microsoft SQL Server TDS (`:1433/tcp`)

The MSSQL listener handles Tabular Data Stream Pre-Login (`0x12`) handshakes and returns a valid Pre-Login response (`0x04`) advertising SQL Server 2022 (`16.0.1000`), allowing scanners and SQL drivers to fingerprint the instance version and encryption policy.

```bash
# Fingerprint SQL Server 2022 over TDS Pre-Login
nmap -p 1433 --script ms-sql-info 10.10.3.15
```

### HTTPS Admin Status (`:443/https`)

All profiles expose a read-only HTTPS status interface on `:443` for quick inspection without installing native database clients:

```bash
curl -sk https://10.10.3.10/api/v1/status
curl -sk https://10.10.3.10/api/v1/tables
curl -sk https://10.10.3.11/api/v1/keys
curl -sk https://10.10.3.12/api/v1/indices
```

## Telemetry Events

When attached to a Simverse `TelemetryBus`, the `database` twin emits structured `TelemetryEvent` records with `category: "database"` (queryable via `GET /_admin/events?category=database`; see [Control Plane](../operate/control-plane.md)):

- **Authentication failures (`warn`)**: Failed PostgreSQL `PasswordMessage`, MySQL `HandshakeResponse41` (`1045`), Redis `AUTH` (`WRONGPASS`), Elasticsearch HTTP Basic Auth (`401`), and MSSQL TDS7 Login (`18456`).
- **Destructive SQL operations (`warn`)**: `DELETE FROM`, `DROP TABLE`, and `TRUNCATE` over PostgreSQL or MySQL.
- **Destructive cache/search operations (`warn`)**: Redis `FLUSHALL` / `FLUSHDB` and Elasticsearch `DELETE /{index}`.
- **Schema & object mutations (`info`)**: SQL `CREATE TABLE`, Redis `DEL`, and Elasticsearch `DELETE /{index}/_doc/{id}`.

## Persistence & Snapshots

Mutable state—SQL databases and tables, Redis strings/hashes/lists, and Elasticsearch indices/documents—is persisted in the shared Simverse store under `device:<id>` (see [Persistence & Snapshots](../operate/persistence.md)). Calling `Reset` or restoring a snapshot deterministically reverts all tables, keys, and indices to baseline state.

## Related Documentation

- [Device Twins Index](index.md)
- [Custom Twin Authoring](custom-twins.md)

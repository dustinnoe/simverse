# Cross-Dialect Persistence, Scenarios, Snapshots, and Audit Assertions

<div class="sv-banner" markdown="1">
**Summary:** To stay lightweight locally while scaling cleanly to shared cloud labs, Simverse abstracts persistence over **embedded SQLite WAL** and **PostgreSQL** via a single DSN. That unified schema powers declarative **YAML scenario seeding**, millisecond **atomic snapshots and rollbacks**, and queryable **audit logs** for deterministic test assertions.
</div>

## One Storage Layer: SQLite Locally, PostgreSQL at Scale

Many applications run SQLite in development and PostgreSQL in production, only to get bitten by subtle SQL incompatibilities (auto-increment syntax, timestamp formats, or parameter placeholders). Simverse eliminates that divergence inside `internal/store/` so switching engines requires changing only one environment variable (`SIMVERSE_DSN`):

| Deployment Mode | `SIMVERSE_DSN` | Backing Engine |
| :--- | :--- | :--- |
| Ephemeral CI / unit tests | `sqlite://:memory:` | Pure-Go in-memory SQLite |
| Local Docker / workstation | `sqlite:///var/lib/simverse/state.db` | Pure-Go SQLite (`modernc.org/sqlite`) in **WAL** mode |
| Shared / scaled cloud range | `postgres://user:pass@host:5432/simverse` | PostgreSQL via `github.com/jackc/pgx/v5/stdlib` |

Locally, Simverse configures SQLite in **WAL (Write-Ahead Logging)** mode. Unlike SQLite's older rollback-journal mode, WAL allows concurrent readers and writers to proceed without blocking each other—important when multiple twins (HTTP, SSH, SNMP, and Admin) hit the database simultaneously.

### How Cross-Dialect Compatibility Is Enforced

Simverse applies four disciplined schema rules so one set of embedded SQL migrations (`internal/store/migrations/`, bundled via Go's `embed.FS`) runs identically on both engines:

1. **UUIDv7 Primary Keys (`TEXT`):** Instead of relying on SQLite `AUTOINCREMENT` vs. PostgreSQL `SERIAL`/`IDENTITY`, Go generates **UUIDv7** IDs (`internal/store/uuid.go`). Unlike random UUIDv4, UUIDv7 embeds a millisecond timestamp in its leading bits, so keys sort chronologically and index efficiently.
2. **UTC RFC3339 Timestamps (`TEXT`):** Storing timestamps as normalized UTC strings (`2026-12-14T13:26:00Z`) preserves lexicographical ordering and avoids database-specific timezone drift.
3. **Automatic Placeholder Rebinding:** Queries are written using `?` placeholders; when running on PostgreSQL, `store.RebindQuery` rewrites them to `$1, $2, ...` while respecting quoted string literals.
4. **Unified Record Model (`twin_records`):** All SaaS twins and device twins persist structured JSON documents through `store.RecordRepository` into a single normalized table keyed by twin, kind, and ID.

## Declarative Scenarios (`POST /_admin/seed`)

Setting up a complex test lab through a long chain of imperative API calls is slow and hard to maintain. Instead, Simverse treats lab state as **declarative data** in a YAML or JSON **scenario** file (such as `examples/scenarios/incident-response.yaml`).

A single scenario document specifies:

- Initial **SaaS state**: GitHub repositories, collaborators, and tokens; Jira projects and issues; Slack channels and users.
- Initial **Device state**: Palo Alto firewall rules and Cisco IOS interfaces/ACLs.
- Optional **initial fault rules** to activate immediately.
- `reset_first: true` to guarantee a clean baseline before seeding.

Scenarios can be loaded automatically at boot (`SIMVERSE_SCENARIO=...`) or pushed dynamically between tests via `POST /_admin/seed`.

## Atomic Cross-Twin Snapshots and Rollbacks

Because every twin stores its state in `twin_records` inside the same relational database, Simverse can snapshot and restore the *entire* cyber range—GitHub, Jira, Slack, Palo Alto, and Cisco IOS together—inside a single atomic database transaction.

```mermaid
flowchart LR
    Seed["1. POST /_admin/seed\nLoad incident-response.yaml"] --> Snap["2. POST /_admin/snapshot\nSave 'pre-containment'"]
    Snap --> Test["3. Execute Playbook\nRevoke PAT, block IP,\nshutdown Gi1/0/2, close SEC-404"]
    Test --> Assert["4. GET /_admin/audit\nAssert exact API & CLI calls"]
    Assert --> Rollback["5. POST /_admin/rollback\nRestore 'pre-containment'"]
    Rollback -.->|"Atomic restore across all twins\nin milliseconds"| Snap
```

This pattern is especially valuable in CI pipelines and security training labs: seed an expensive multi-service scenario once, take a named checkpoint (`pre-containment`), run destructive tests repeatedly, and roll back to the exact pre-test state in milliseconds.

## Deterministic Test Assertions with `/_admin/audit`

Verifying complex automation solely by inspecting final state can miss subtle bugs—such as a script sending duplicate requests, calling a deprecated endpoint, or retrying too aggressively.

Simverse records every interaction across HTTP, HTTPS, SSH, and SNMP in `audit_logs`, storing protocol, twin, method, host, path, redacted headers (`Authorization` values are stripped), request body snapshot, status code, duration (`duration_ms`), and any applied fault.

Tests can query the log directly through `GET /_admin/audit` with filters (`?twin=`, `?method=`, `?protocol=`, `?path=`, `?limit=`):

```bash
curl -s "http://127.0.0.1:9090/_admin/audit?twin=github&method=POST&path=revoke"
```

That gives CI suites concrete, machine-readable proof of every request the software under test actually emitted across the entire virtual network.

## Key Takeaways

- Using **UUIDv7** keys, **UTC RFC3339** strings, SQLite **WAL** mode, and automatic `?` -> `$1` query rebinding lets Simverse run identically on embedded SQLite and PostgreSQL.
- **Declarative YAML scenarios** seed multi-service SaaS and device topologies reproducibly in one request.
- Storing all twins in one relational schema enables millisecond **atomic snapshots and rollbacks** across the whole range.
- **`GET /_admin/audit`** records protocol-level evidence (with redacted auth headers) so automated tests can assert exact runtime behavior.

---

## Continue Reading

- **Previous:** [Fault Injection, Rate Limiting, and Resilience Testing](fault-injection-and-chaos.md)
- **Back to index:** [Simverse Field Guide](index.md)
- **Operational references:** [Scenarios & Seeding](../operate/scenarios.md), [Persistence & Snapshots](../operate/persistence.md), and [Control Plane (`/_admin`) & Audit](../operate/control-plane.md)

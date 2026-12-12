# Persistence (SQLite & PostgreSQL) & Snapshots

<div class="sv-banner" markdown="1">
Simverse uses zero-dependency pure-Go SQLite (`modernc.org/sqlite`) by default and switches cleanly to PostgreSQL (`pgx/v5`) by changing a single environment variable (`SIMVERSE_DSN`).
</div>

## DSN-Driven Storage Switching

| Environment | `SIMVERSE_DSN` Value | Engine |
| :--- | :--- | :--- |
| Ephemeral CI / Unit Tests | `sqlite://:memory:` | In-memory SQLite |
| Local Workstation / Docker | `sqlite:///var/lib/simverse/state.db` | Embedded SQLite WAL (`CGO_ENABLED=0`) |
| Shared Cloud / Scaled Range | `postgres://simverse:pass@db.internal:5432/simverse?sslmode=disable` | PostgreSQL via `pgx/v5/stdlib` |

## Cross-Dialect Schema Discipline

To guarantee identical migrations and queries across SQLite and PostgreSQL:

1. **UUIDv7 Primary Keys (`TEXT`)**: Generated monotonically in Go (`internal/store/uuid.go`), avoiding `AUTOINCREMENT` vs. `SERIAL` divergence.
2. **UTC RFC3339 Timestamps (`TEXT`)**: Sortable lexicographically and timezone-agnostic.
3. **Automatic Placeholder Rebinding**: `store.RebindQuery` rewrites `?` placeholders to `$1, $2, ...` when running on PostgreSQL while respecting string literals.
4. **Embedded Migrations**: SQL migrations under `internal/store/migrations/` are embedded via `embed.FS` and applied atomically on boot.

## Instant Cross-Twin Snapshots & Rollback

Because all SaaS and Device twins persist state through `store.RecordRepository` into `twin_records`, you can capture and restore the entire cyber-range atomically:

```bash
# Capture pre-test checkpoint
curl -s -X POST http://127.0.0.1:9090/_admin/snapshot \
  -d '{"name":"pre-playbook"}'

# ... run destructive containment tests ...

# Restore every twin (GitHub, Jira, Slack, Palo Alto, Cisco IOS) in milliseconds
curl -s -X POST http://127.0.0.1:9090/_admin/rollback \
  -d '{"name":"pre-playbook"}'
```

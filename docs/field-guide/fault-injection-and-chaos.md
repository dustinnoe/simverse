# Fault Injection, Rate Limiting, and Resilience Testing

<div class="sv-banner" markdown="1">
**Summary:** Automation tested only against fast, error-free local mocks routinely fails during real incidents when APIs enforce rate limits, latency spikes, or TCP connections drop mid-flight. Simverse's **Fault Engine** lets you inject deterministic or probabilistic L7 and L4 failures per twin via `POST /_admin/faults`.
</div>

## Why Happy-Path Tests Hide Operational Bugs

Most integration tests run exclusively on the "happy path": every HTTP endpoint returns `200 OK` in under 5 milliseconds and every SSH session stays open cleanly.

Real production environments rarely behave that way—especially during a security incident when alerting spikes and multiple automation workers hit the same APIs concurrently:

- SaaS providers (GitHub, Jira, Slack) enforce strict **rate limits**, returning HTTP `429 Too Many Requests` when a burst of calls arrives.
- Cloud APIs experience transient **`500` / `502` / `503`** errors or tail-latency spikes that trigger poorly tuned client timeouts.
- Firewall and switch management sessions drop TCP connections or lose UDP SNMP packets across congested WAN links.

If your playbook lacks timeouts, retry logic, **exponential backoff** (increasing the wait between retries), or idempotency checks, it will fail silently or crash mid-containment. **Fault injection** reproduces these failure modes on demand in your test suite.

## Failure Modes Supported by Simverse (`internal/core/fault.go`)

Because Simverse's `FaultEngine` executes in both the HTTP router middleware (`Router.dispatchHTTP`) and the L4 device dispatcher (`NetRouter`), a single rule API (`POST /_admin/faults`) controls failures across SaaS twins and network devices alike.

```json
{
  "twin": "jira",
  "path_prefix": "/rest/api/3/search",
  "latency_ms": 250,
  "jitter_ms": 100,
  "http_status": 429,
  "http_body": "{\"error\":\"rate limit exceeded\"}",
  "drop_packet": false,
  "probability": 0.5
}
```

### 1. Latency and Jitter (Timing Faults)
- **`latency_ms`:** Adds a fixed delay before a request reaches the twin handler (works on both HTTP and L4 SSH/SNMP traffic).
- **`jitter_ms`:** Adds a random delay in `[0, jitter_ms]` on top of `latency_ms` to simulate variable network congestion and uncover race conditions or tight timeout budgets.

### 2. HTTP Status Overrides (`429`, `500`, `503`)
Setting `http_status` short-circuits the request before it mutates twin state and returns that status code with an optional `http_body` plus an `X-Simverse-Fault` response header. Scoping the rule with `path_prefix` lets you break one specific API route (such as Jira search or GitHub token revocation) while keeping the rest of the twin healthy.

### 3. L4 Connection and Packet Drops (`drop_packet: true`)
Real network failures often produce no HTTP status code at all. When `drop_packet` is enabled:

- On **HTTP / SSH (TCP)**, Simverse hijacks or abruptly closes the underlying TCP socket mid-flight, forcing the client to handle `EOF` or `connection reset by peer`.
- On **SNMP (UDP)**, Simverse silently discards the datagram so the client must exercise its UDP retransmission and timeout logic.

### 4. Probabilistic Firing (`probability`)
Setting `probability` between `0.0` and `1.0` controls how often a matching rule triggers (`0` or `1.0` fires on 100% of requests; `0.5` fires on roughly half):

- **`probability: 1.0`** verifies hard-failure handling (clean error reporting, alerting, and partial-rollback behavior when a dependency is completely unavailable).
- **`probability: 0.5`** verifies transient-failure recovery—proving your client actually retries with backoff and succeeds on a subsequent attempt without creating duplicate tickets or duplicate firewall rules.

```mermaid
flowchart LR
    Req["Inbound Request\n(HTTP / SSH / SNMP)"] --> Match{"Rule matches twin/path\n& probability roll?"}
    Match -->|"No"| Twin["Normal Twin Handler"]
    Match -->|"Yes: Delay"| Sleep["Apply latency_ms +\nrandom(0..jitter_ms)"] --> Check{"Status override\nor drop_packet?"}
    Check -->|"None"| Twin
    Check -->|"http_status"| Err["Return HTTP 429 / 500\n(+ X-Simverse-Fault)"]
    Check -->|"drop_packet"| Drop["Close TCP Socket /\nDrop UDP Packet"]
    Err --> Audit["Log in /_admin/audit\n(with fault description)"]
    Drop --> Audit
    Twin --> Audit
```

## Verifying Retry Behavior via `/_admin/audit`

Every intercepted request—whether delayed, overridden with `429`, or dropped—is still written to `audit_logs` alongside the applied fault description. That lets an automated test assert not only that a playbook eventually succeeded, but *how* it recovered (for example, confirming three total calls to `jira.simverse` where the first two received `429` and the third returned `200`).

## Key Takeaways

- **Fault injection** exposes missing timeouts, broken retry loops, and non-idempotent side effects before production outages do.
- Simverse supports **fixed latency**, **random jitter**, **scoped HTTP status overrides (`429`/`500`)**, **TCP/UDP drops**, and **probability dials** across all twins.
- Combining fault rules with `GET /_admin/audit` turns resilience testing into repeatable, automated CI assertions.

---

## Continue Reading

- **Previous:** [Emulating Network Gear: SSH, SNMPv2c, and PAN-OS XML APIs](network-device-protocols.md)
- **Next:** [Cross-Dialect Persistence, Scenarios, Snapshots, and Audit Assertions](state-scenarios-and-snapshots.md)
- **API recipes:** [Fault Injection & Chaos Testing](../operate/fault-injection.md)

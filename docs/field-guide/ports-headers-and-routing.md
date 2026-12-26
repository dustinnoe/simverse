# Host/SNI Multiplexing, Shared Middleware, and Fallback Ports

<div class="sv-banner" markdown="1">
**Summary:** Simverse serves multiple simulated SaaS platforms, device web APIs, and its own control plane from a single HTTP/HTTPS listener by multiplexing on the HTTP `Host` header and TLS SNI. Every dispatched twin automatically passes through shared fault-injection and audit middleware, while unprivileged environments fall back cleanly to localhost port offsets.
</div>

## Port Layout Inside `simversed`

TCP and UDP port numbers allow one process to expose distinct network protocols simultaneously. Simverse uses standard protocol ports whenever permissions allow so existing tools connect with their default settings:

| Port & Transport | Protocol / Role | Default Consumers |
| :--- | :--- | :--- |
| **`22/tcp`** | SSH CLI | `ssh`, Paramiko, Netmiko, Ansible targeting `10.10.0.1` / `10.10.0.2` |
| **`53/udp`, `53/tcp`** | Embedded Split-DNS | OS stub resolver (NRPT / `systemd-resolved`) for `*.simverse` |
| **`161/udp`** | SNMPv2c responder | `snmpget`, `snmpwalk`, monitoring pollers targeting `10.10.0.2` |
| **`443/tcp`** (or **`8443`**) | Multiplexed HTTPS | SaaS twins (`github.simverse`, `jira.simverse`, `slack.simverse`), `admin.simverse`, and device XML/REST APIs |
| **`8080/tcp`** | Multiplexed HTTP | Optional plain HTTP ingress |
| **`9090/tcp`** | Control Plane (`/_admin`) | Test harnesses, CI scripts, and onboarding commands |
| **`51820/udp`** | Embedded WireGuard | WireGuard clients routing `10.10.0.0/16` into the userspace netstack |

## Layer 7 Multiplexing: Routing by `Host` Header and SNI

When `github.simverse`, `jira.simverse`, `slack.simverse`, and `admin.simverse` all resolve to `127.0.0.1`, they connect to the exact same TCP socket (`:443` or `:8443`). Serving multiple logical web applications from one IP and port is known as **Layer 7 (L7) host-based multiplexing**—the same technique used by reverse proxies like Nginx, Envoy, and HAProxy.

Every HTTP/1.1+ request includes a `Host` header identifying the intended target:

```http
POST /applications/tokens/revoke HTTP/1.1
Host: github.simverse
Authorization: Bearer ghp_sim_LEAKED_SECRET_424242
Content-Type: application/json
```

In `internal/core/router.go`, `Router.ServeHTTP` normalizes `r.Host` (falling back to `r.TLS.ServerName` from TLS SNI if needed) and resolves the destination in strict precedence order:

1. **Control Plane bypass:** Requests addressed to `admin.<TLD>` or any path starting with `/_admin` route straight to the Admin API handler without polluting the twin audit log or triggering twin fault rules.
2. **SaaS twin lookup:** `Registry.LookupSaaSByHost(host)` matches `github.simverse`, `jira.simverse`, `slack.simverse`, or any custom registered `SaaSTwin`.
3. **Device management HTTP/HTTPS lookup:** `Registry.LookupDeviceByHost(host)` matches device hostnames (`fw01.net.simverse`) or virtual IPs (`10.10.0.1`) and dispatches to `DeviceTwin.HandleHTTP`.
4. **Unregistered host:** Returns a structured `404 Not Found` JSON response pointing the caller to `GET /_admin/twins`.

```mermaid
flowchart LR
    Req["Inbound HTTP/HTTPS\n(Single Listener)"] --> Router["Host/SNI Router\n(internal/core/router.go)"]
    Router -->|"admin.simverse or /_admin/*"| Admin["Control Plane\n(No Twin Faults/Audit)"]
    Router -->|"Matched SaaSTwin / DeviceTwin"| MW["Shared Dispatch Middleware\n1. Snapshot body (<=16 KB)\n2. FaultEngine.ApplyHTTP()\n3. Record Audit Entry"]

    MW --> GH["GitHub Twin"]
    MW --> Jira["Jira Twin"]
    MW --> Slack["Slack Twin"]
    MW --> PA["Palo Alto XML API"]
```

## Why Shared Middleware Matters

Rather than asking every twin implementation to handle chaos rules or audit logging independently, `Router.dispatchHTTP` wraps *every* matched twin call in a single middleware pipeline:

1. **Body capture:** Snapshots up to `16 KB` of the request body so test assertions can inspect exact payloads without exhausting memory on large uploads.
2. **Fault evaluation:** Calls `FaultEngine.ApplyHTTP` before the twin handler runs. If a latency delay, HTTP `429`/`500` override, or connection drop triggers, the middleware short-circuits cleanly and still records the applied fault.
3. **Status recording & audit persistence:** Wraps `http.ResponseWriter` in a `statusRecorder` to capture the final HTTP status code and wall-clock latency (`duration_ms`), redacts `Authorization` headers, and writes a row to `audit_logs`.

As a result, anyone implementing a custom `SaaSTwin` or `DeviceTwin` in Go automatically inherits dynamic TLS, Split-DNS, chaos testing, and audit assertions without writing any boilerplate.

## Privileged Ports and Localhost Fallbacks

On Unix-like systems, binding to ports below `1024` (`22`, `53`, `161`, `443`) requires root privileges or the `CAP_NET_BIND_SERVICE` capability. Similarly, binding arbitrary device IPs inside `10.10.0.0/16` directly on Linux requires `CAP_NET_ADMIN`.

When running `simversed` locally as a normal unprivileged user (for example, `go run ./cmd/simversed` during development or inside restricted CI runners), Simverse does not fail to start. Instead, `NetRouter` automatically allocates deterministic **localhost port offsets** on `127.0.0.1` starting at `SIMVERSE_DEVICE_BASE_PORT` (default `22000`, incrementing by `10` per device):

- **Device 0 (`fw01`):** SSH `127.0.0.1:22000`, HTTPS `127.0.0.1:22001`, SNMP `127.0.0.1:22002`
- **Device 1 (`sw01`):** SSH `127.0.0.1:22010`, HTTPS `127.0.0.1:22011`, SNMP `127.0.0.1:22012`

Calling `GET /_admin/twins` always returns the exact active `fallback_ports` mapping so automated tests can discover them programmatically.

## Key Takeaways

- L7 **Host/SNI multiplexing** lets one HTTP/HTTPS listener serve all `*.simverse` SaaS twins, device web APIs, and `admin.simverse`.
- Centralizing **fault injection and audit logging** in router middleware guarantees uniform behavior across built-in and custom twins while keeping `Authorization` headers redacted.
- Automatic **localhost fallback ports (`22000+`)** allow unprivileged local development and CI execution without root or `CAP_NET_ADMIN`.

---

## Continue Reading

- **Previous:** [Dynamic Root CAs, SNI, and On-the-Fly TLS Certificates](on-the-fly-tls-certificates.md)
- **Next:** [Virtual Device Subnets (`10.10.0.0/16`), Local Routing, and Embedded WireGuard](virtual-subnets-and-wireguard.md)
- **Extend Simverse:** [Writing Custom Twins (Go API)](../twins/custom-twins.md)

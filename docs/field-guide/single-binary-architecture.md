# Single-Binary Simulation: Go Concurrency vs. Multi-Container Labs

<div class="sv-banner" markdown="1">
**Summary:** Traditional cyber ranges and integration labs spin up separate VMs or Docker containers for every simulated service, consuming gigabytes of RAM and minutes of startup time. Simverse compiles DNS, dynamic TLS, HTTP routing, SSH, SNMP, WireGuard, and SQLite into a **single static Go binary** (`simversed`) that runs in under 40 MB of memory.
</div>

## The Overhead of Multi-Container and VM Labs

If you build a test environment with a GitHub clone, a Jira server, a Slack mock, a virtual firewall, a virtual switch, a DNS server, and a database using conventional virtualization, each component typically runs as its own virtual machine or container.

While containerization is far lighter than full hardware virtualization, running 7 to 15 separate containers still introduces real operational costs:

- **Memory and CPU overhead:** Every runtime (JVM, Python interpreter, Node.js, or guest Linux kernel for a virtual network appliance) reserves its own baseline heap and OS resources.
- **Startup latency:** Waiting for databases, message brokers, and virtual appliances to boot and pass health checks can turn a 3-second test suite into a 5-minute pipeline.
- **Networking complexity:** Coordinating Docker bridge networks, port mappings, DNS resolution between containers, and host-to-container routing quickly becomes fragile across Windows, macOS, and Linux.
- **Fragmented state:** Taking a synchronized snapshot across five independent databases and two virtual appliances is difficult and slow.

## What `CGO_ENABLED=0` Static Compilation Gives Simverse

Simverse avoids multi-service sprawl by compiling the entire simulation engine into a single native executable (`simversed`) written in Go with `CGO_ENABLED=0`.

In Go, `CGO_ENABLED=0` disables linking against external C shared libraries (like `glibc` or system `libsqlite3`). Instead, every dependency is pure Go and statically compiled into the binary:

| Subsystem | Pure-Go Implementation | Why It Matters |
| :--- | :--- | :--- |
| **Split-DNS** | `github.com/miekg/dns` | No external BIND, dnsmasq, or CoreDNS container needed |
| **TLS & Root CA** | Go `crypto/tls` + `crypto/x509` | No OpenSSL CLI calls or external reverse proxy (nginx/Caddy) |
| **Virtual VPN** | `golang.zx2c4.com/wireguard` + `gvisor.dev/gvisor` | No kernel WireGuard module or OS TUN driver required inside the container |
| **Database** | `modernc.org/sqlite` + `pgx/v5` | Zero-dependency embedded SQLite without C bindings, plus native Postgres support |
| **Device Protocols** | `golang.org/x/crypto/ssh` + `gosnmp` | Full SSH and SNMP servers directly in-process |

Because the resulting binary has zero shared-library dependencies, Simverse's `Dockerfile` uses a **multi-stage build**: the first stage compiles `simversed` using the Go toolchain, and the second stage copies only the compiled executable into a minimal Alpine Linux image.

## Running Six Network Services Inside One Process

Running DNS (`:53`), HTTP/HTTPS (`:8080`/`:8443`/`:443`), Control Plane (`:9090`), SSH (`:22`), SNMP (`:161`), and WireGuard (`:51820`) concurrently inside one process is practical because of Go's concurrency model—**goroutines**.

Unlike OS threads, which typically allocate 1–8 MB of stack memory and require kernel context switches, a goroutine starts with only **2 KB of stack** and is scheduled in userspace by the Go runtime across available CPU cores. When a goroutine blocks on network I/O (waiting for an SSH keystroke, an HTTP request, or a DNS UDP packet), the Go runtime parks it and immediately schedules another ready goroutine.

```mermaid
flowchart TB
    subgraph Bin["simversed (Single Static Go Binary · < 40 MB RAM)"]
        direction LR
        DNS["Embedded Split-DNS\n(:53 UDP/TCP)"]
        HTTP["Host/SNI Router + CA\n(:443 / :8080 / :8443)"]
        WG["wireguard-go + gVisor\n(:51820 UDP)"]
        Admin["Control Plane\n(:9090)"]
        Store[("Unified Store\nSQLite WAL / Postgres")]
    end

    DNS --- Store
    HTTP --- Store
    WG --- Store
    Admin --- Store
```

Running everything in one process also enables capabilities that are hard to achieve in multi-container setups:

- **Shared in-memory registry:** Adding or seeding a `DeviceTwin` immediately updates the DNS server, the HTTP router, the L4 netrouter, and the WireGuard listener in the same address space.
- **Unified state & atomic snapshots:** Every twin reads and writes through the same `store.RecordRepository`, making cross-twin snapshots and rollbacks a single database transaction.
- **Sub-second boot:** `simversed` starts all listeners, applies embedded SQL migrations, and loads a YAML scenario in milliseconds—making it fast enough to spin up fresh inside CI pipelines.

## Local-to-Cloud Portability

Because all services live behind one container and one logical namespace (`*.simverse` and `10.10.0.0/16`), the exact same Docker image runs unchanged on a developer's Windows or Linux workstation and on a remote cloud VM.

Client scripts always target `https://github.simverse` or `10.10.0.1`—never hardcoded host IPs. Migrating a test suite from a local laptop to a shared cloud range requires only pointing your host's Split-DNS rule and WireGuard endpoint at the cloud VM's IP address.

## Key Takeaways

- Compiling with `CGO_ENABLED=0` produces a self-contained static binary with no external runtime or C library dependencies.
- Go goroutines allow DNS, TLS, HTTP routing, SSH, SNMP, WireGuard, and SQLite to run concurrently inside one process in under 40 MB of RAM.
- Consolidating the range into one process makes cross-twin coordination, instant snapshots, and local-to-cloud portability straightforward.

---

## Continue Reading

- **Previous:** [Stateful Digital Twins and Zero-Blast-Radius Testing](digital-twins-and-cyber-ranges.md)
- **Next:** [Split-DNS and Private Top-Level Domains (`*.simverse`)](split-dns-and-private-domains.md)
- **Technical reference:** [Architecture & Core Concepts](../learn/architecture.md) and [Single-Container Docker Deployment](../learn/docker-deployment.md)

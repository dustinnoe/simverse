# Split-DNS and Private Top-Level Domains (`*.simverse`)

<div class="sv-banner" markdown="1">
**Summary:** Simverse assigns every simulated service a realistic hostname under a private top-level domain (`*.simverse`). Rather than modifying `/etc/hosts` or hijacking your machine's primary DNS resolver, Simverse uses **Split-DNS** so only `.simverse` queries route to its embedded DNS server (`:53`), leaving normal internet and corporate DNS untouched.
</div>

## Why `/etc/hosts` and Global DNS Overrides Break Down

In local development or small demos, mapping a custom domain like `github.local` to `127.0.0.1` is usually done by editing `/etc/hosts` (or `C:\Windows\System32\drivers\etc\hosts`). That approach stops scaling quickly in a multi-service simulation:

- `/etc/hosts` does not support wildcards (`*.simverse`). Every time you add a new SaaS twin, custom service, or network device (`fw02.net.simverse`), every developer has to edit their hosts file manually.
- If you move Simverse from `127.0.0.1` to a cloud VM, every entry in `/etc/hosts` has to be rewritten.

The other common shortcut—changing your system's primary network adapter DNS server to point at a local lab DNS server—causes a different operational headache: the moment you stop the lab container, *all* DNS resolution on your machine fails until you manually restore your network settings.

## Choosing a Private Top-Level Domain (`.simverse`)

Simverse namespaces all simulated services under a configurable private TLD—by default, **`.simverse`** (`SIMVERSE_TLD`).

Because `.simverse` is not a public ICANN top-level domain, there is zero ambiguity between simulated targets (`github.simverse`, `jira.simverse`, `slack.simverse`, `fw01.net.simverse`) and production internet domains (`github.com`, `slack.com`). Even if a misconfigured test script runs without Simverse online, `.simverse` lookups will fail cleanly with `NXDOMAIN` instead of accidentally hitting a live production API.

## How Split-DNS Works at the OS Level

**Split-DNS** (also called conditional DNS forwarding) instructs the operating system's DNS stub resolver to route queries to different DNS servers based on the domain suffix:

- Queries ending in **`.simverse`** go directly to Simverse's embedded DNS server (`127.0.0.1:53` locally, or your cloud VM's IP).
- All other queries (`.com`, `.org`, internal corporate domains) continue using your default Wi-Fi, Ethernet, or VPN DNS servers unchanged.

```mermaid
flowchart LR
    App["Browser / curl / SDK / SSH"] --> Stub["OS DNS Stub Resolver\n(Split-DNS Policy)"]
    Stub -->|"*.simverse"| SimDNS["Simverse Embedded DNS\n(miekg/dns · :53 UDP/TCP)"]
    Stub -->|"All other domains"| Upstream["Default OS / ISP / Corp DNS"]

    SimDNS -->|"github.simverse, jira.simverse"| Ingress["A Record -> 127.0.0.1\n(SIMVERSE_DNS_INGRESS_IP)"]
    SimDNS -->|"fw01.net.simverse"| DevIP["A Record -> 10.10.0.1\n(Registered DeviceTwin IP)"]
```

Modern operating systems support Split-DNS natively without third-party software:

- **Windows (NRPT — Name Resolution Policy Table):** Windows evaluates NRPT rules before falling back to interface DNS settings. One elevated PowerShell command registers the namespace cleanly (automated by `scripts/onboard-windows.ps1`):
  ```powershell
  Add-DnsClientNrptRule -Namespace ".simverse" -NameServers "127.0.0.1"
  ```
- **Linux (`systemd-resolved`):** A routing-only domain prefixed with `~` restricts queries for that suffix to a specific interface resolver:
  ```bash
  sudo resolvectl dns lo 127.0.0.1
  sudo resolvectl domain lo ~simverse
  ```

If `simversed` is stopped, normal web browsing and corporate tools remain completely unaffected.

## Inside Simverse's Embedded DNS Server (`internal/core/dns.go`)

Simverse embeds a lightweight authoritative DNS server powered by `github.com/miekg/dns` listening on both `:53/udp` and `:53/tcp` (with a short 5-second A-record TTL so dynamic topology changes propagate quickly). When an `A` (IPv4) query arrives, `DNSServer.handleQuery` resolves it in four deterministic steps:

1. **Exact `DeviceTwin` hostname lookup:** Simverse checks its live `Registry` for registered network devices. Queries for `fw01.net.simverse` or `sw01.net.simverse` return the device's dedicated virtual IP inside `10.10.0.0/16` (`10.10.0.1`, `10.10.0.2`).
2. **Registered `SaaSTwin` and `admin.<TLD>` lookup:** Queries matching `admin.<TLD>` or any registered SaaS twin hostname (`github.simverse`, `api.github.simverse`, `jira.simverse`, `slack.simverse`) return `SIMVERSE_DNS_INGRESS_IP` (default `127.0.0.1`).
3. **Strict `NXDOMAIN` for unregistered or unloaded `*.<TLD>` names:** Any other hostname inside `.<TLD>`—including a device or SaaS twin that was dynamically unloaded—immediately returns an authoritative `NXDOMAIN` (never falling back to `127.0.0.1` and never forwarding upstream).
4. **Out-of-scope domains:** If a non-`.simverse` query reaches the server directly, Simverse returns `NXDOMAIN` by default—or forwards it upstream if `SIMVERSE_DNS_UPSTREAM` is explicitly configured.

!!! tip "Decoupling client config from deployment location"
    Because automation scripts reference hostnames (`https://github.simverse`, `https://fw01.net.simverse`) rather than IP addresses, switching between a local Docker container and a remote cloud VM requires zero code changes—only updating the Split-DNS target IP and `SIMVERSE_DNS_INGRESS_IP`.

## Key Takeaways

- Private TLDs (`*.simverse`) guarantee complete separation between simulated lab targets and real internet services.
- **Split-DNS** via Windows NRPT or Linux `systemd-resolved` avoids `/etc/hosts` maintenance and never disrupts normal DNS when the lab is off.
- Simverse's embedded `miekg/dns` server dynamically serves dedicated `10.10.0.0/16` A records for `DeviceTwin` hostnames and `SIMVERSE_DNS_INGRESS_IP` for all other `*.simverse` names.

---

## Continue Reading

- **Previous:** [Single-Binary Simulation: Go Concurrency vs. Multi-Container Labs](single-binary-architecture.md)
- **Next:** [Dynamic Root CAs, SNI, and On-the-Fly TLS Certificates](on-the-fly-tls-certificates.md)
- **Setup guide:** [Windows & Linux Host Onboarding](../learn/host-onboarding.md)

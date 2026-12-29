# Virtual Networking & Embedded WireGuard (`10.10.0.0/16`)

<div class="sv-banner" markdown="1">
Simverse answers on any dedicated IP inside `10.10.0.0/16` (e.g., `10.10.0.1:22`, `10.10.0.2:161`) without creating hundreds of Docker bridge containers or OS network interfaces.
</div>

## Two-Tier Architecture

### Tier 1: Linux Per-Device Local Routes
On Linux hosts and Docker containers granted `CAP_NET_ADMIN`, `internal/core/netrouter.go` manages a per-device host route for each loaded twin:

```bash
ip route add local 10.10.0.1/32 dev lo
```

- `NetRouter` binds dedicated per-IP protocol listeners (`10.10.0.1:22`, `10.10.0.1:443`, `10.10.0.2:161`, etc.) and tracks established TCP connections per device.
- When a device is unloaded via `DELETE /_admin/twins/devices/{id}` (or pruned by a scenario), `NetRouter` immediately closes its listeners, cancels and force-closes active connections, and runs `ip route del local <ip>/32 dev lo` so the kernel stops routing or replying to ICMP for that IP. All managed routes are also removed on `simversed` shutdown.

### Tier 2: Embedded Userspace WireGuard + gVisor Netstack
For **Windows hosts** (where Docker Desktop's VM isolates container routes) and **remote cloud VMs**:

- `internal/core/wireguard.go` and `internal/core/wgnet.go` embed `golang.zx2c4.com/wireguard` paired directly with gVisor's userspace TCP/IP stack (`gvisor.dev/gvisor/pkg/tcpip/stack`) inside the single `simversed` binary.
- Exposes one UDP port (`51820`) advertising `AllowedIPs = 10.10.0.0/16` (reserving `10.10.254.1` for the gateway and `10.10.254.2` for the client peer).
- Automatically generates and persists Curve25519 keypairs in `SIMVERSE_DATA_DIR/wg-keys.json`.
- Serves a ready-to-import client profile from `GET /_admin/wg-client.conf`.
- Adds and removes virtual device IPs **in-place** on gVisor NIC 1 (`AddProtocolAddress` / `RemoveAddress`) with `SO_REUSEADDR` listeners and per-device connection tracking—so loading or unloading a twin never restarts the WireGuard tunnel or interrupts connections to other running devices, and unloaded IPs immediately stop answering ICMP, TCP, and UDP traffic.

### Unprivileged Localhost Fallback
When neither `CAP_NET_ADMIN` nor privileged ports are available (such as running `go run ./cmd/simversed` locally on Windows or in unprivileged CI), `NetRouter` dynamically binds and reconciles per-device port-offset listeners on `127.0.0.1` starting at `SIMVERSE_DEVICE_BASE_PORT` (`22000`) for non-dedicated-IP devices:

- Slot 0 (`fw01`): SSH `127.0.0.1:22000`, HTTPS `127.0.0.1:22001`, SNMP `127.0.0.1:22002`
- Slot 1 (`sw01`): SSH `127.0.0.1:22010`, HTTPS `127.0.0.1:22011`, SNMP `127.0.0.1:22012`

Dynamically added devices receive the lowest free port slot without shifting existing devices' ports, and unloading a device immediately closes its fallback sockets, terminates active connections, and clears its `fallback_ports` entry. Query `GET /_admin/twins` at any time to see the exact active `fallback_ports` map.

## Multi-Hop Routed Topologies & Optional Latency

By default, every device IP inside `SIMVERSE_DEVICE_CIDR` behaves as a flat single-hop subnet. When a scenario includes a top-level `network:` block, `internal/core/topology.go` and `internal/core/topology_packet.go` insert a userspace Layer 3/Layer 2 forwarding plane in front of `WGNet` (`internal/core/wgnet.go`) for both Direct Local TUN (`-enable-tun`) and Embedded WireGuard (`-enable-wg`):

- **Realistic `traceroute` / `tracert`:** Each L3 hop (firewall, router, or L3 switch) decrements the IPv4 TTL and synthesizes RFC 792 **ICMP Time Exceeded (Type 11, Code 0)** packets sourced from that hop's ingress interface IP when TTL reaches `0`. Unrouted prefixes return **ICMP Destination Network Unreachable (Type 3, Code 0)**, and downed subnet switches return **ICMP Destination Host Unreachable (Type 3, Code 1)**.
- **L2 vs. L3 switches:** Switches attached to `network.subnets[].switch` default to `role: switch_l2`—they do not decrement IP TTL (matching real Ethernet switches), while still contributing switching latency and link state. Setting `role: switch_l3` turns a switch into an L3 hop.
- **Per-vendor initial TTLs & reverse DNS (`PTR`):** Outbound packets are stamped with vendor-appropriate initial TTLs (`128` Windows, `255` Cisco IOS / F5, `64` Linux / PAN-OS / FortiOS) before decrementing across return hops. `internal/core/dns.go` serves `in-addr.arpa` `PTR` records for both endpoint and router transit interface IPs so `traceroute` resolves hostnames at every hop.
- **Optional FIFO link latency:** Each transit link and switch can configure `latency_ms`, `jitter_ms`, and `loss_pct`. Packets are scheduled through a per-flow FIFO delay queue (`internal/core/topology_delay.go`) so jitter never causes artificial TCP packet reordering. Set `network.latency.enabled: false` (or toggle it live via `POST /_admin/network/latency`) to run simulations at full speed with zero delay while keeping identical multi-hop routes.
- **Automatic failover:** When `network.routing.mode` is `auto` (the default), Simverse computes weighted shortest-path routing tables (FIBs) per L3 device using each link's `cost`. Taking a primary link down via `PATCH /_admin/network/links/{id}` immediately recomputes FIBs and reroutes traffic over higher-cost backup paths.

!!! info "Transport requirement"
    Multi-hop L3 routing, TTL decrement, and link latency operate on raw userspace IP packets and require **Direct Local TUN** (`-enable-tun`) or **Embedded WireGuard** (`-enable-wg`). Tier 1 Linux local loopback routes (`ip route add local .../32 dev lo`) and localhost fallback ports remain flat.

See `examples/scenarios/enterprise-network.yaml` for a complete 5-subnet, multi-router, 5-switch reference scenario.

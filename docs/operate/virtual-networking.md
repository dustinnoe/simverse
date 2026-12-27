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

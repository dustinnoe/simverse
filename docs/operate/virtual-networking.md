# Virtual Networking & Embedded WireGuard (`10.10.0.0/16`)

<div class="sv-banner" markdown="1">
Simverse answers on any dedicated IP inside `10.10.0.0/16` (e.g., `10.10.0.1:22`, `10.10.0.2:161`) without creating hundreds of Docker bridge containers or OS network interfaces.
</div>

## Two-Tier Architecture

### Tier 1: Linux Local Route + `LocalAddr()` Dispatch
On Linux hosts and Docker containers granted `CAP_NET_ADMIN`, `simversed` runs:

```bash
ip route add local 10.10.0.0/16 dev lo
```

- The Linux kernel delivers packets addressed to *any* IP in `10.10.0.0/16` to local wildcard sockets (`0.0.0.0:22`, `0.0.0.0:161`).
- `internal/core/netrouter.go` inspects `conn.LocalAddr()` (e.g., `10.10.0.1:22`), resolves the matching `DeviceTwin` in `Registry`, runs L4 fault injection and audit logging, and invokes `HandleSSH` / `HandleSNMP`.

### Tier 2: Embedded Userspace WireGuard + gVisor Netstack
For **Windows hosts** (where Docker Desktop's VM isolates container routes) and **remote cloud VMs**:

- `internal/core/wireguard.go` embeds `golang.zx2c4.com/wireguard` paired with `wireguard/tun/netstack` (gVisor userspace TCP/IP stack) inside the single `simversed` binary.
- Exposes one UDP port (`51820`) advertising `AllowedIPs = 10.10.0.0/16`.
- Automatically generates and persists Curve25519 keypairs in `SIMVERSE_DATA_DIR/wg-keys.json`.
- Serves a ready-to-import client profile from `GET /_admin/wg-client.conf`.
- Binds SSH (`:22`), HTTPS (`:443` with dynamic CA), and SNMP (`:161`) directly onto each device's virtual IP inside the userspace stack.

### Unprivileged Localhost Fallback
When neither `CAP_NET_ADMIN` nor privileged ports are available (such as running `go run ./cmd/simversed` locally on Windows or in unprivileged CI), `NetRouter` automatically binds per-device port-offset listeners on `127.0.0.1` starting at `SIMVERSE_DEVICE_BASE_PORT` (`22000`):

- Device 0 (`fw01`): SSH `127.0.0.1:22000`, HTTPS `127.0.0.1:22001`, SNMP `127.0.0.1:22002`
- Device 1 (`sw01`): SSH `127.0.0.1:22010`, HTTPS `127.0.0.1:22011`, SNMP `127.0.0.1:22012`

Query `GET /_admin/twins` at any time to see the exact active `fallback_ports` map.

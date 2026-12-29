# Virtual Device Subnets (`10.10.0.0/16`), Local Routing, and Embedded WireGuard

<div class="sv-banner" markdown="1">
**Summary:** Unlike HTTP/HTTPS services that can share a single IP via the `Host` header, Layer 4 protocols like SSH (`:22`) and SNMP (`:161`) have no hostname header and require dedicated IP addresses. Simverse serves an entire virtual `/16` subnet (`10.10.0.0/16`) using a **Two-Tier Virtual Networking** design: Linux kernel local routing (Tier 1) and an embedded **WireGuard + gVisor userspace netstack** (Tier 2).
</div>

## Why Network Devices Need Dedicated IPs

In the [previous article](ports-headers-and-routing.md), we saw how Simverse multiplexes GitHub, Jira, and Slack on `127.0.0.1:443` by reading the HTTP `Host` header or TLS SNI.

Layer 4 device protocols do not have an equivalent mechanism:

- An **SSH** connection to port `22` negotiates encryption and authentication over raw TCP without sending the hostname the user typed.
- An **SNMPv2c** query to UDP port `161` carries an OID and community string, not a target hostname.

If a simulated Palo Alto firewall and a simulated Cisco switch both listened on `127.0.0.1:22`, the server would have no way to distinguish which appliance a client intended to manage.

To make standard tools (`ssh`, `snmpget`, Ansible, Netmiko) work on default ports without custom port mappings, Simverse assigns each `DeviceTwin` its own IPv4 address from a configurable RFC 1918 private CIDR block—by default **`10.10.0.0/16`** (`65,534` usable host addresses, starting with `10.10.0.1` for `fw01` and `10.10.0.2` for `sw01`).

## Tier 1: Linux Per-Device Local Loopback Routes

Creating individual virtual network interfaces (`veth` pairs or dummy NICs) for dozens or hundreds of simulated devices adds OS overhead and setup complexity.

On Linux hosts and Docker containers granted `CAP_NET_ADMIN`, Simverse installs a per-device local host route inside `internal/core/netrouter.go` for each loaded twin:

```bash
ip route add local 10.10.0.1/32 dev lo
```

A `local` host route tells the Linux kernel that `10.10.0.1` belongs to the local host and should be delivered to local sockets bound to that IP rather than forwarded out a physical gateway.

Simverse then binds dedicated listeners on that device's active ports (for example, `10.10.0.1:22`, `10.10.0.1:443`, `10.10.0.2:161`) and tracks established connections per device:

1. When a client connects to `10.10.0.1:22`, the kernel delivers the SYN packet directly to the Palo Alto `DeviceTwin`'s SSH listener.
2. `NetRouter` applies L4 fault injection and audit logging, then invokes `HandleSSH`.
3. When the device is dynamically unloaded (or `simversed` shuts down), `NetRouter` closes its listeners, cancels and force-closes active connections, and deletes `local 10.10.0.1/32 dev lo` so the IP leaves no residual route or ICMP listener in the kernel.

## Tier 2: Why Windows and Cloud VMs Need Embedded WireGuard

Tier 1 local routing works seamlessly when the client and `simversed` share the same Linux network namespace, but it runs into two hard boundaries in real deployments:

- **Windows & macOS (Docker Desktop):** Docker containers run inside a hidden Linux VM. The host Windows OS has no direct Layer 3 route into the container's `lo` interface for `10.10.0.0/16`.
- **Remote Cloud VMs:** If Simverse runs on an EC2 or GCP instance, RFC 1918 packets addressed to `10.10.0.1` cannot traverse the public internet unencapsulated.

To make `10.10.0.0/16` reachable natively from Windows laptops and across cloud networks without requiring complex host routing tables or separate VPN containers, Simverse embeds a full **WireGuard** server directly inside `simversed` (`internal/core/wireguard.go`).

```mermaid
flowchart TB
    subgraph T1["Tier 1: Linux Host / Container (CAP_NET_ADMIN)"]
        LClient["Client: ssh admin@10.10.0.1"] --> LRoute["Linux Kernel Local Route\nip route add local 10.10.0.1/32 dev lo"]
        LRoute --> LBind["Per-Device Socket (10.10.0.1:22)\nRemoved cleanly on unload"]
    end

    subgraph T2["Tier 2: Windows Workstation / Remote Cloud VM"]
        WClient["Client: ssh admin@10.10.0.1"] --> WGClient["Host WireGuard Client\nAllowedIPs = 10.10.0.0/16"]
        WGClient -->|"Encrypted UDP :51820"| WGServer["Embedded wireguard-go +\ngVisor Userspace Netstack"]
    end

    LBind --> Dev["DeviceTwin Registry\nfw01 (10.10.0.1) · sw01 (10.10.0.2)"]
    WGServer --> Dev
```

### How `wireguard-go` + gVisor Netstack Works Under the Hood

Normally, running a VPN server inside a Docker container requires `/dev/net/tun` and privileged host kernel access to create a virtual network interface. Simverse eliminates that requirement by combining two pure-Go libraries:

1. **`golang.zx2c4.com/wireguard` (`wireguard-go`):** Implements the WireGuard cryptographic tunnel (Curve25519 key exchange, ChaCha20-Poly1305 packet encryption) over a single exposed UDP port (**`:51820/udp`**).
2. **Direct gVisor userspace TCP/IP stack (`internal/core/wgnet.go`):** Instead of handing decrypted IP packets to the Linux kernel, WireGuard feeds them directly into an in-process `gvisor.dev/gvisor/pkg/tcpip/stack` instance. Simverse assigns each registered `DeviceTwin` IP onto NIC 1 with `AddProtocolAddress`, binds its enabled protocol listeners (SSH, SMB, WinRM, DCOM, HTTPS, SNMP) with `SO_REUSEADDR`, and strips the IP in-place via `RemoveAddress` when a twin is unloaded—without restarting the WireGuard tunnel or disrupting other running devices.

### Zero-Friction Client Onboarding

On startup, `WireGuardServer` automatically generates and persists server and client Curve25519 keypairs in `SIMVERSE_DATA_DIR/wg-keys.json` and exposes a ready-to-import client profile at:

```bash
curl http://127.0.0.1:9090/_admin/wg-client.conf -o simverse-wg.conf
```

The profile sets `AllowedIPs = 10.10.0.0/16`, meaning WireGuard routes *only* traffic destined for Simverse's virtual device subnet through the tunnel—never capturing your regular internet or corporate traffic.

### Direct Local TUN Mode (`-enable-tun`, No WireGuard Client Needed)

When running `simversed` directly on your local workstation (Windows, macOS, or Linux) with Administrator / `sudo` privileges, you can skip the external WireGuard client entirely by enabling **direct local TUN mode** (`-enable-tun` / `SIMVERSE_ENABLE_TUN=true`):

- **Windows:** `TUNServer` (`internal/core/tun_windows.go`) locates or auto-downloads the official SHA-256-verified `wintun.dll` into `SIMVERSE_DATA_DIR`, creates a `simverse` Wintun adapter, configures `10.10.254.2/16` (`store=active`, metric `1`), and pumps IP packets straight into the shared gVisor netstack.
- **Linux / macOS:** Creates a local `/dev/net/tun` or `utun` interface and installs the `SIMVERSE_DEVICE_CIDR` route directly.
- When `simversed` exits, the virtual adapter and route are torn down automatically.

## Key Takeaways

- L4 device protocols (SSH, SNMP) lack hostname headers, so Simverse assigns each `DeviceTwin` a dedicated IP inside `10.10.0.0/16`.
- **Tier 1** installs per-device `ip route add local <ip>/32 dev lo` host routes on Linux and deletes them when a twin is unloaded or `simversed` stops.
- **Tier 2** embeds `wireguard-go` and **gVisor userspace netstack** on `:51820/udp`, adding and removing device IPs in-place so Windows hosts and remote cloud clients get direct encrypted access to `10.10.0.0/16` without tunnel restarts or stale IPs.

---

## Continue Reading

- **Previous:** [Host/SNI Multiplexing, Shared Middleware, and Fallback Ports](ports-headers-and-routing.md)
- **Next:** [Emulating Network Gear: SSH, SNMPv2c, and PAN-OS XML APIs](network-device-protocols.md)
- **Technical reference:** [Virtual Networking & WireGuard](../operate/virtual-networking.md)

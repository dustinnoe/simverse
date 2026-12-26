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

## Tier 1: Linux Local Loopback Routing + `LocalAddr()` Dispatch

Creating individual virtual network interfaces (`veth` pairs or dummy NICs) for dozens or hundreds of simulated devices adds OS overhead and setup complexity.

On Linux hosts and Docker containers granted `CAP_NET_ADMIN`, Simverse uses a single Linux kernel routing feature inside `internal/core/netrouter.go`:

```bash
ip route add local 10.10.0.0/16 dev lo
```

A `local` route tells the Linux kernel that *every* IP address in `10.10.0.0/16` belongs to the local host and should be delivered to local sockets rather than forwarded out a physical gateway.

Simverse then binds wildcard listeners on `0.0.0.0:22` (TCP) and `0.0.0.0:161` (UDP):

1. When a client connects to `10.10.0.1:22`, the kernel routes the SYN packet to Simverse's wildcard TCP listener.
2. `NetRouter` inspects `conn.LocalAddr()`, which preserves the exact destination IP the client dialed (`10.10.0.1`).
3. `Registry.LookupDeviceByIP` resolves `10.10.0.1` to the Palo Alto `DeviceTwin`, applies L4 fault injection and audit logging, and invokes `HandleSSH`.

With one route and one socket per protocol, a single process can answer on thousands of distinct IP addresses.

## Tier 2: Why Windows and Cloud VMs Need Embedded WireGuard

Tier 1 local routing works seamlessly when the client and `simversed` share the same Linux network namespace, but it runs into two hard boundaries in real deployments:

- **Windows & macOS (Docker Desktop):** Docker containers run inside a hidden Linux VM. The host Windows OS has no direct Layer 3 route into the container's `lo` interface for `10.10.0.0/16`.
- **Remote Cloud VMs:** If Simverse runs on an EC2 or GCP instance, RFC 1918 packets addressed to `10.10.0.1` cannot traverse the public internet unencapsulated.

To make `10.10.0.0/16` reachable natively from Windows laptops and across cloud networks without requiring complex host routing tables or separate VPN containers, Simverse embeds a full **WireGuard** server directly inside `simversed` (`internal/core/wireguard.go`).

```mermaid
flowchart TB
    subgraph T1["Tier 1: Linux Host / Container (CAP_NET_ADMIN)"]
        LClient["Client: ssh admin@10.10.0.1"] --> LRoute["Linux Kernel Local Route\nip route add local 10.10.0.0/16 dev lo"]
        LRoute --> LWild["Wildcard Socket (0.0.0.0:22)\nDispatches via conn.LocalAddr()"]
    end

    subgraph T2["Tier 2: Windows Workstation / Remote Cloud VM"]
        WClient["Client: ssh admin@10.10.0.1"] --> WGClient["Host WireGuard Client\nAllowedIPs = 10.10.0.0/16"]
        WGClient -->|"Encrypted UDP :51820"| WGServer["Embedded wireguard-go +\ngVisor Userspace Netstack"]
    end

    LWild --> Dev["DeviceTwin Registry\nfw01 (10.10.0.1) · sw01 (10.10.0.2)"]
    WGServer --> Dev
```

### How `wireguard-go` + gVisor Netstack Works Under the Hood

Normally, running a VPN server inside a Docker container requires `/dev/net/tun` and privileged host kernel access to create a virtual network interface. Simverse eliminates that requirement by combining two pure-Go libraries:

1. **`golang.zx2c4.com/wireguard` (`wireguard-go`):** Implements the WireGuard cryptographic tunnel (Curve25519 key exchange, ChaCha20-Poly1305 packet encryption) over a single exposed UDP port (**`:51820/udp`**).
2. **`wireguard/tun/netstack` (gVisor userspace TCP/IP stack):** Instead of handing decrypted IP packets to the Linux kernel, WireGuard feeds them directly into an in-process Go TCP/IP stack. Simverse binds every registered `DeviceTwin` IP (`10.10.0.1`, `10.10.0.2`, ...) along with SSH (`:22`), HTTPS (`:443` with the dynamic CA), and SNMP (`:161`) directly inside this userspace stack.

### Zero-Friction Client Onboarding

On startup, `WireGuardServer` automatically generates and persists server and client Curve25519 keypairs in `SIMVERSE_DATA_DIR/wg-keys.json` and exposes a ready-to-import client profile at:

```bash
curl http://127.0.0.1:9090/_admin/wg-client.conf -o simverse-wg.conf
```

The profile sets `AllowedIPs = 10.10.0.0/16`, meaning WireGuard routes *only* traffic destined for Simverse's virtual device subnet through the tunnel—never capturing your regular internet or corporate traffic.

## Key Takeaways

- L4 device protocols (SSH, SNMP) lack hostname headers, so Simverse assigns each `DeviceTwin` a dedicated IP inside `10.10.0.0/16`.
- **Tier 1** uses `ip route add local 10.10.0.0/16 dev lo` and `conn.LocalAddr()` inspection on Linux to serve an entire `/16` from wildcard sockets.
- **Tier 2** embeds `wireguard-go` and **gVisor userspace netstack** on `:51820/udp`, giving Windows hosts and remote cloud clients direct encrypted access to `10.10.0.0/16` without host TUN drivers or routing hacks.

---

## Continue Reading

- **Previous:** [Host/SNI Multiplexing, Shared Middleware, and Fallback Ports](ports-headers-and-routing.md)
- **Next:** [Emulating Network Gear: SSH, SNMPv2c, and PAN-OS XML APIs](network-device-protocols.md)
- **Technical reference:** [Virtual Networking & WireGuard](../operate/virtual-networking.md)

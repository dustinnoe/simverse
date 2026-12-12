# Glossary

**Control Plane (`/_admin`)**
: The dedicated management HTTP API (default `:9090` or `https://admin.simverse`) used to seed scenarios, inject faults, take snapshots, roll back state, download certificates/WireGuard configs, and query audit trails.

**Device Twin (`DeviceTwin`)**
: A stateful simulated network appliance (such as a Palo Alto firewall or Cisco IOS switch) assigned a dedicated IP inside `SIMVERSE_DEVICE_CIDR` (`10.10.0.0/16`) and serving L4/L7 protocols (SSH, SNMP, XML/REST).

**Fault Injection**
: Programmatic chaos rules applied via `POST /_admin/faults` to introduce latency, jitter, HTTP error codes (`429`, `500`), or L4 connection/packet drops on specific twins or paths.

**NRPT (Name Resolution Policy Table)**
: Windows built-in Split-DNS mechanism (`Add-DnsClientNrptRule`) that forwards *only* `.simverse` DNS queries to `simversed` while leaving all other internet/corporate DNS untouched.

**SaaS Twin (`SaaSTwin`)**
: A stateful behavioral clone of a cloud HTTP/HTTPS API (such as GitHub, Jira, or Slack) routed via the HTTP `Host` header and TLS SNI under `*.simverse`.

**Scenario**
: A declarative YAML or JSON document describing initial repositories, tickets, channels, tokens, network device rules/interfaces, and optional fault rules loaded at startup or via `POST /_admin/seed`.

**Tier 1 Virtual Networking**
: Linux kernel local routing (`ip route add local 10.10.0.0/16 dev lo`) combined with wildcard protocol listeners and `conn.LocalAddr()` dispatch.

**Tier 2 Virtual Networking**
: Embedded userspace `wireguard-go` paired with gVisor `netstack` (`:51820/udp`), allowing Windows hosts and remote clients to reach `10.10.0.0/16` natively without host routing hacks.

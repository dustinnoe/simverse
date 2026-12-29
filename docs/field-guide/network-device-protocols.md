# Emulating Network Gear: SSH, SNMPv2c, and PAN-OS XML APIs

<div class="sv-banner" markdown="1">
**Summary:** Managing routers, switches, and firewalls programmatically requires speaking legacy and vendor-specific protocols—not just REST/JSON. Simverse emulates **SSH CLIs**, **SNMPv2c MIB-II responders**, and the **Palo Alto PAN-OS XML API**, backing every protocol on a device with one shared persistent state store.
</div>

## How Infrastructure Automation Talks to Network Appliances

Web developers spend most of their time working with REST or GraphQL APIs over HTTPS. Network operations and security engineering, however, rely on a broader mix of protocols—many designed decades ago and still standard across enterprise hardware.

Simverse v0.1 implements three of the most common network management interfaces across its built-in Palo Alto (`10.10.0.1`) and Cisco IOS (`10.10.0.2`) device twins.

### 1. SSH CLI (`:22/tcp`)

**SSH (Secure Shell)** provides an encrypted remote command-line session. Automation tools like Ansible, Netmiko, Paramiko, and shell scripts connect over SSH in two distinct modes:

- **Interactive PTY sessions:** Navigating vendor prompt hierarchies (such as Cisco IOS user exec `sw01>`, privileged exec `sw01#`, global config `sw01(config)#`, and interface config `sw01(config-if)#`).
- **Non-interactive `exec` channels:** Passing semicolon-delimited or single commands directly in the SSH exec payload:
  ```bash
  ssh admin@10.10.0.2 "configure terminal; interface GigabitEthernet1/0/2; shutdown; end; show ip interface brief"
  ```

Simverse embeds a pure-Go SSH server (`golang.org/x/crypto/ssh` via `internal/sshserver`) that handles authentication, key exchange, interactive line editing, terminal width tracking (`pty-req` and `window-change`), shell-authentic interactive tab completion and `?` help (distinct behaviors for Cisco IOS, Palo Alto PAN-OS, Linux Bash, Windows `cmd.exe`, and Windows PowerShell), and `exec` requests identically to real device management planes.

### 2. SNMPv2c (`:161/udp`)

**SNMP (Simple Network Management Protocol)** is a lightweight, UDP-based protocol used by monitoring platforms (such as Prometheus `snmp_exporter`, Zabbix, and Nagios) and verification scripts to poll device telemetry and interface status.

SNMP exposes device state as a hierarchical tree of numeric **OIDs (Object Identifiers)** defined by standardized **MIBs (Management Information Bases)**. In Simverse's Cisco IOS twin, the embedded SNMPv2c responder supports both `GetRequest` (read one exact OID) and `GetNextRequest` (walk the tree sequentially, as `snmpwalk` does) across standard **MIB-II** OIDs:

| OID | MIB-II Object | Live Behavior in Simverse (`sw01`) |
| :--- | :--- | :--- |
| `.1.3.6.1.2.1.1.1.0` | `sysDescr` | Cisco IOS model and software version string |
| `.1.3.6.1.2.1.1.3.0` | `sysUpTime` | Process uptime in hundredths of a second (`TimeTicks`) |
| `.1.3.6.1.2.1.1.5.0` | `sysName` | Device hostname (`sw01`) |
| `.1.3.6.1.2.1.2.1.0` | `ifNumber` | Total count of configured interfaces |
| `.1.3.6.1.2.1.2.2.1.2.<idx>` | `ifDescr` | Interface name (`GigabitEthernet1/0/1`, etc.) |
| `.1.3.6.1.2.1.2.2.1.7.<idx>` | `ifAdminStatus` | `1` (`up`) or `2` (`down`) — read live from persistent state |
| `.1.3.6.1.2.1.2.2.1.8.<idx>` | `ifOperStatus` | `1` (`up`) or `2` (`down`) — read live from persistent state |

SNMPv2c authenticates requests using a plaintext **community string** (default `public`), which Simverse validates on incoming UDP packets.

### 3. PAN-OS XML API (`:443/tcp`)

Enterprise next-generation firewalls such as Palo Alto PAN-OS expose an HTTPS management API (`/api/`) using XML payloads and query parameters (`type=keygen`, `type=op`, `type=config`, `type=commit`).

A critical operational detail of PAN-OS—and a frequent source of bugs in security automation—is its **two-stage configuration model**:

1. **Candidate configuration:** Calling `type=config&action=set` (or `set rulebase security rules ...` over SSH) stages a security policy rule in the **candidate config**, but does **not** enforce it yet.
2. **Running configuration:** Calling `type=commit` promotes the candidate config into the active **running config** and increments the commit job counter.

If a SOAR playbook stages a `deny` rule to block a command-and-control IP (`198.51.100.44`) and forgets to issue `commit`, the active policy never changes. Because Simverse models candidate and running states separately, integration tests catch missing-commit bugs immediately.

## Cross-Protocol State Consistency

A common limitation of standalone protocol mocks is that an SSH simulator and an SNMP simulator know nothing about each other. In Simverse, every protocol handler on a `DeviceTwin` reads from and writes to the **same `store.RecordRepository` rows**.

```mermaid
flowchart LR
    subgraph Cisco["Cisco IOS Twin (10.10.0.2)"]
        SSH1["SSH CLI (:22)\nshutdown Gi1/0/2"] --> State1[("Shared Device State\nGi1/0/2: admin=down, oper=down")]
        SNMP1["SNMPv2c (:161/udp)\nGet ifAdminStatus.2 -> 2"] <--> State1
    end

    subgraph PA["Palo Alto Twin (10.10.0.1)"]
        XML["XML API (:443)\nconfig set + commit"] --> State2[("Shared Policy State\nCandidate & Running Rules")]
        SSH2["SSH CLI (:22)\nshow running security-policy"] <--> State2
    end
```

This enables realistic multi-tool verification patterns:

- Isolate a compromised host by running `shutdown` on `GigabitEthernet1/0/2` via SSH, then assert via `snmpget` that `.1.3.6.1.2.1.2.2.1.7.2` transitioned from `1` (`up`) to `2` (`down`).
- Push and commit a firewall block rule via the PAN-OS XML API over HTTPS, then verify it via `ssh admin@10.10.0.1 "show running security-policy"`.

## Key Takeaways

- Network automation depends on **SSH (`:22`)**, **SNMPv2c (`:161/udp`)**, and vendor **XML/REST APIs (`:443`)**—not just standard JSON endpoints.
- Simverse faithfully models vendor semantics like Cisco IOS CLI modes, MIB-II OID walks, and Palo Alto's **candidate vs. running** commit workflow.
- Sharing one persistent store across all protocols on each `DeviceTwin` guarantees that mutations made via one interface immediately appear in every other interface.

---

## Continue Reading

- **Previous:** [Virtual Device Subnets (`10.10.0.0/16`), Local Routing, and Embedded WireGuard](virtual-subnets-and-wireguard.md)
- **Next:** [Fault Injection, Rate Limiting, and Resilience Testing](fault-injection-and-chaos.md)
- **Twin references:** [Palo Alto PAN-OS Firewall Twin](../twins/paloalto.md) and [Cisco IOS Switch/Router Twin](../twins/cisco-ios.md)

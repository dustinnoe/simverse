# Stateful Digital Twins and Zero-Blast-Radius Testing

<div class="sv-banner" markdown="1">
**Summary:** Simverse replaces brittle, stateless HTTP mocks with **stateful digital twins**—behavioral clones of SaaS APIs and network devices backed by a real database. This lets teams test destructive security and infrastructure automation end-to-end with **zero blast radius**.
</div>

## Why Production Automation Is Hard to Test

Modern security and infrastructure engineering relies heavily on automated workflows (often called **SOAR playbooks**—*Security Orchestration, Automation, and Response*). When a monitoring alert triggers, an automated playbook may execute a chain of destructive actions across several systems in seconds:

1. Revoke a leaked GitHub Personal Access Token (PAT) and remove a compromised collaborator.
2. Push and commit a `deny` rule on a Palo Alto perimeter firewall to block an attacker's IP address.
3. Connect to a Cisco access switch via SSH and run `shutdown` on the port serving a compromised workstation.
4. Create or transition a Jira incident ticket and post a containment summary in Slack.

In production, a subtle bug in any step—such as a malformed firewall rule, an off-by-one interface index, or an overly broad token revocation—can cause an outage. **Blast radius** describes the scope of real systems impacted when an operation fails or misbehaves.

Testing against real cloud sandboxes or physical lab hardware reduces risk, but introduces major operational friction: cloud APIs enforce rate limits and require paid accounts, physical network gear is expensive and slow to reset, and shared staging environments accumulate leftover state from other developers.

## Stateless Mocks vs. Stateful Digital Twins

In unit tests, developers commonly use **stateless mocks** (such as HTTP stub servers) that match a URL pattern and return a hardcoded JSON response. That approach works for isolated function tests, but fails on multi-step integration and playbook tests.

Consider what happens when a playbook revokes a GitHub token, then a verification step attempts to authenticate with that same token, or when a script shuts down a switch interface over SSH and a monitoring check polls the switch over SNMP to confirm the port is down. A stateless stub cannot model cause and effect across requests or across protocols.

A **stateful digital twin** persists every mutation to a shared backing store and enforces the behavioral rules of the real system:

| Capability | Stateless HTTP Mock | Simverse Digital Twin |
| :--- | :--- | :--- |
| **State persistence** | None; responses are static or ephemeral | Persists records in SQLite WAL or PostgreSQL |
| **Workflow validation** | Returns fixed HTTP codes regardless of prior calls | Enforces real state transitions (e.g., revoked PATs stop working; PAN-OS rules stay staged until `commit`) |
| **Protocol coverage** | Typically HTTP/JSON only | HTTPS/REST, PAN-OS XML API, SSH CLI, and SNMPv2c |
| **Cross-protocol sync** | Not supported | SSH mutations immediately reflect in SNMP OIDs and XML API queries |
| **Reset speed** | Fast, but no complex state to manage | Sub-second atomic reset and snapshot rollback via `/_admin` |

Because the twin responds with realistic headers, payloads, and state transitions, your real SDKs, CLI tools (`curl`, `ssh`, `snmpget`), and automation frameworks run unmodified against Simverse.

## SaaS Twins and Network Device Twins

Enterprise automation almost always spans two distinct layers: cloud web APIs and on-premises network infrastructure. Simverse models both through two clean Go interfaces (`internal/core/registry.go`):

```mermaid
flowchart LR
    Client["Playbooks / SDKs / CLI Tools"] --> SaaS["SaaS Twins (*.simverse · HTTPS)"]
    Client --> Devices["Device Twins (10.10.0.0/16 · L4/L7)"]

    SaaS --> GH["GitHub Twin\nRepos, PRs, Tokens, Webhooks"]
    SaaS --> Jira["Jira Twin\nProjects, Issues, JQL, Transitions"]
    SaaS --> Slack["Slack Twin\nChannels, Messages, Sessions, Events"]

    Devices --> FW["Palo Alto PAN-OS (10.10.0.1)\nXML API (:443) + SSH CLI (:22)"]
    Devices --> SW["Cisco IOS Switch (10.10.0.2)\nSSH CLI (:22) + SNMPv2c (:161)"]
```

- **`SaaSTwin`:** Handles HTTP/HTTPS API traffic routed by hostname (for example, `github.simverse`, `jira.simverse`, `slack.simverse`). Even side effects like GitHub outbound webhooks are executed for real.
- **`DeviceTwin`:** Represents a network appliance bound to a dedicated IP address inside Simverse's virtual subnet (`10.10.0.0/16`), serving SSH (`:22`), SNMPv2c (`:161/udp`), and device management HTTPS (`:443`).

## Why Determinism Matters in CI and Security Drills

Real networks are inherently non-deterministic: third-party APIs fluctuate in latency, shared staging data drifts over time, and transient outages happen unpredictably. That makes automated integration tests flaky and difficult to debug.

Simverse is designed to be **deterministic**—starting from the same initial state and running the same sequence of operations produces the exact same outcome every time:

- **Declarative seeding:** The entire initial topology (repositories, tokens, tickets, firewall rules, switch ports) is defined in a version-controlled YAML or JSON [scenario](../operate/scenarios.md).
- **Isolated execution:** No external users or background services mutate your environment behind the scenes.
- **Instant rewind:** Named snapshots (`POST /_admin/snapshot` and `POST /_admin/rollback`) restore all twins simultaneously so test suites can repeat destructive drills cleanly in milliseconds.

## Key Takeaways

- **Blast radius** measures how much production infrastructure is exposed to bugs in destructive automation; Simverse eliminates it during testing.
- **Stateful digital twins** remember mutations and enforce real behavioral constraints across both cloud APIs and network protocols.
- Separating `SaaSTwin` (hostname-routed HTTPS) and `DeviceTwin` (dedicated-IP L4/L7) lets Simverse emulate complete multi-tier incident-response environments deterministically.

---

## Continue Reading

- **Next:** [Single-Binary Simulation: Go Concurrency vs. Multi-Container Labs](single-binary-architecture.md)
- **Hands-on:** [Getting Started](../learn/getting-started.md) or browse the [Simulated Twins](../twins/github.md) docs.

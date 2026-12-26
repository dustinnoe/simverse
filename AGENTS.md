# Simverse Agent & Documentation Guide

This file defines repository conventions and the documentation writing style for Simverse so all docs, guides, and future contributions stay consistent.

## Audience & Technical Level

Write documentation for a **junior engineer or recent IT/Computer Science graduate** who understands foundational concepts—such as HTTP, DNS, IPv4/CIDR, TLS, SQL, SSH, and containers—but has limited hands-on production, networking, or security operations experience.

- **Assume basic literacy, not operational mastery.** Do not re-teach what a website, IP address, or database is from scratch. Instead, explain *how* these mechanisms behave in real infrastructure, *why* naive approaches break in practice, and *how* Simverse implements them.
- **Explain practical and specialized concepts directly.** When introducing operational tools or protocol details—such as Windows NRPT, TLS SNI, IP SANs, `CAP_NET_ADMIN`, userspace netstacks, SQLite WAL mode, UUIDv7, SNMP MIB-II OIDs, or candidate vs. running firewall configuration—explain what they do and why they matter in plain, precise technical language.

## Tone & Writing Style

- **Clear, direct, and technical.** Respect the reader's intelligence. Keep sentences concise and active, with short paragraphs and scannable headings. Never address the reader as a student or mention coursework, classes, or school in user-facing documentation.
- **Use analogies sparingly.** Do not force a metaphor or analogy for every concept. Only use a brief comparison when it genuinely illuminates an abstract systems trade-off; otherwise, prefer direct explanation paired with concrete examples, packet/request flows, config snippets, or diagrams.
- **Bridge theory to Simverse's real code.** In conceptual guides (`docs/field-guide/`), explain the general networking or systems principle first, then show exactly how Simverse implements it (referencing real packages, endpoints, ports, flags, and environment variables).
- **Stay faithful to the implementation.** Verify ports, CLI flags, environment variables (`SIMVERSE_*`), HTTP endpoints (`/_admin/*`), and Go package names against the codebase before documenting them.
- **Original voice and naming.** Never copy third-party documentation hub names or exact article titles.

## Documentation Layout

| Directory | Purpose |
| :--- | :--- |
| `docs/learn/` | Quickstart, deployment, host onboarding, and high-level architecture |
| `docs/field-guide/` | Conceptual deep dives explaining the underlying technologies behind Simverse |
| `docs/twins/` | Per-twin behavioral references and custom Go twin authoring |
| `docs/operate/` | Operational how-tos (scenarios, `/_admin` control plane, faults, networking, persistence) |
| `docs/reference/` | Configuration variables, working specification, and glossary |
| `landing/` | Interactive splash page bundled alongside compiled docs into `site/` |

## Formatting & Authoring Conventions

- **Zensical / MkDocs styling:** Reuse existing CSS helpers from `docs/assets/stylesheets/extra.css`:
  - `.sv-banner` for concise top-of-page summaries
  - `.sv-card-grid` and `.sv-card` for index pages
  - `.sv-pill` for inline metadata tags
  - Standard admonitions (`!!! info`, `!!! tip`, `!!! warning`) for callouts
- **Mermaid diagrams:** Quote node labels that contain parentheses, colons, or special characters (for example, `A["WireGuard (:51820 UDP)"]`) to avoid rendering errors.
- **Strict links:** `mkdocs.yml` enforces `strict: true` along with `invalid_links: true` and `invalid_link_anchors: true`. Always use valid relative paths between Markdown files.

## Verification Workflow

After editing documentation or landing page assets, always run both checks from the repository root:

```powershell
.venv\Scripts\python.exe scripts\check_docs.py
.venv\Scripts\python.exe scripts\build_site.py
```

Both commands must exit with status `0` and zero warnings or broken links.

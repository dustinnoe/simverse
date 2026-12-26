#!/usr/bin/env python3
"""Validate Simverse documentation structure, nav links, vendored assets, and YAML scenarios."""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
LANDING = ROOT / "landing"
SCENARIOS = ROOT / "examples" / "scenarios"
MKDOCS = ROOT / "mkdocs.yml"
MERMAID_ASSET = DOCS / "assets" / "vendor" / "mermaid" / "mermaid-12.3.0.min.js"

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+?)(?:#[^)]+)?\)")


def collect_nav_paths(nav: Any) -> list[str]:
    paths: list[str] = []
    if isinstance(nav, list):
        for item in nav:
            paths.extend(collect_nav_paths(item))
    elif isinstance(nav, dict):
        for val in nav.values():
            paths.extend(collect_nav_paths(val))
    elif isinstance(nav, str):
        paths.append(nav)
    return paths


class _MkDocsLoader(yaml.SafeLoader):
    pass


_MkDocsLoader.add_multi_constructor(
    "tag:yaml.org,2002:python/name:",
    lambda loader, suffix, node: f"python/name:{suffix}",
)


def main() -> int:
    errors: list[str] = []

    if not MKDOCS.is_file():
        errors.append("missing mkdocs.yml")
    else:
        cfg = yaml.load(MKDOCS.read_text(encoding="utf-8"), Loader=_MkDocsLoader)
        nav_paths = collect_nav_paths(cfg.get("nav", []))
        for rel in nav_paths:
            target = DOCS / rel
            if not target.is_file():
                errors.append(f"mkdocs.yml nav target missing: docs/{rel}")

    if not MERMAID_ASSET.is_file():
        errors.append(f"missing vendored Mermaid bundle: {MERMAID_ASSET.relative_to(ROOT)}")
    else:
        digest = hashlib.sha256(MERMAID_ASSET.read_bytes()).hexdigest()
        if len(digest) != 64:
            errors.append("invalid Mermaid bundle checksum")

    # Validate landing page required files
    for req in ("index.html", "styles.css", "app.js", "favicon.svg"):
        if not (LANDING / req).is_file():
            errors.append(f"missing landing asset: landing/{req}")

    # Validate internal relative links across all docs/*.md files
    md_files = sorted(DOCS.rglob("*.md"))
    if not md_files:
        errors.append("no markdown documentation files found under docs/")
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        # Strip fenced code blocks before checking markdown links
        stripped = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
        for match in MD_LINK_RE.finditer(stripped):
            href = match.group(1).strip()
            if not href or href.startswith(("http://", "https://", "mailto:", "file://")):
                continue
            target = (md.parent / href).resolve()
            if not target.exists():
                errors.append(f"{md.relative_to(ROOT)}: broken relative link -> {href}")

    # Validate YAML scenarios
    scenario_files = sorted(SCENARIOS.glob("*.yaml"))
    if not scenario_files:
        errors.append("no YAML scenario files found under examples/scenarios/")
    for sc_file in scenario_files:
        try:
            data = yaml.safe_load(sc_file.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            errors.append(f"{sc_file.relative_to(ROOT)}: invalid YAML: {exc}")
            continue
        if not isinstance(data, dict) or not data.get("name"):
            errors.append(f"{sc_file.relative_to(ROOT)}: scenario must define top-level 'name'")

    if errors:
        print("Simverse documentation check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Simverse docs check passed ({len(md_files)} markdown docs, "
        f"{len(scenario_files)} YAML scenarios, landing bundle verified)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

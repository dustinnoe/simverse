#!/usr/bin/env python3
"""Build and optionally serve the combined Simverse splash page + compiled docs site.

Output layout (ready for Cloudflare Pages, GitHub Pages, Netlify, or any static host):
  site/
    index.html        <- Interactive Simverse splash page (from landing/)
    styles.css
    app.js
    favicon.svg
    docs/             <- Compiled Simverse Docs (built by Zensical from docs/)
      index.html
      learn/...
      twins/...
      operate/...
      reference/...
"""

from __future__ import annotations

import argparse
import functools
import http.server
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LANDING_DIR = ROOT / "landing"
SITE_DIR = ROOT / "site"
DOCS_OUT_DIR = SITE_DIR / "docs"


def find_zensical() -> list[str]:
    """Locate the zensical CLI in the active Python environment, sibling venv, or PATH."""
    exe_dir = Path(sys.executable).resolve().parent
    candidates = [
        exe_dir / "zensical.exe",
        exe_dir / "zensical",
        ROOT / ".venv" / "Scripts" / "zensical.exe",
        ROOT / ".venv" / "bin" / "zensical",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return [str(candidate)]
    found = shutil.which("zensical")
    if found:
        return [found]
    return [sys.executable, "-m", "zensical"]


def copy_landing() -> None:
    if not LANDING_DIR.is_dir():
        raise SystemExit(f"error: landing source directory not found: {LANDING_DIR}")

    SITE_DIR.mkdir(parents=True, exist_ok=True)
    for entry in SITE_DIR.iterdir():
        if entry.name == "docs":
            continue
        if entry.is_dir():
            shutil.rmtree(entry)
        else:
            entry.unlink()

    for src in LANDING_DIR.iterdir():
        dst = SITE_DIR / src.name
        if src.is_dir():
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)


def build_docs() -> None:
    cmd = [*find_zensical(), "build", "--clean", "--strict"]
    print(f"+ {' '.join(cmd)}")
    subprocess.run(cmd, cwd=ROOT, check=True)


def verify_bundle() -> None:
    landing_index = SITE_DIR / "index.html"
    docs_index = DOCS_OUT_DIR / "index.html"
    if not landing_index.is_file():
        raise SystemExit(f"error: missing built landing page: {landing_index}")
    if not docs_index.is_file():
        raise SystemExit(f"error: missing built docs subdirectory: {docs_index}")

    file_count = sum(1 for p in SITE_DIR.rglob("*") if p.is_file())
    print(f"Built deployable Simverse site in {SITE_DIR} ({file_count} files):")
    print(f"  Splash page : {landing_index.relative_to(ROOT)}")
    print(f"  Docs        : {docs_index.relative_to(ROOT)}")


def serve_site(host: str, port: int) -> None:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(SITE_DIR))
    with http.server.ThreadingHTTPServer((host, port), handler) as server:
        url = f"http://{host}:{port}/"
        print(f"Serving Simverse site at {url} (Docs at {url}docs/)")
        print("Press Ctrl+C to stop.")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nServer stopped.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Package Simverse interactive splash page + compiled Zensical docs into site/."
    )
    parser.add_argument(
        "--skip-docs",
        action="store_true",
        help="Only copy landing/ into site/ (reuse existing site/docs/).",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start a local HTTP preview server for site/ after building.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Preview server host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8088, help="Preview server port (default: 8088).")
    args = parser.parse_args()

    copy_landing()
    if not args.skip_docs:
        build_docs()
    verify_bundle()

    if args.serve:
        serve_site(args.host, args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Write mcp_oauth/MANIFEST.json (version + SHA-256 of every package file).

    python scripts/build_manifest.py           # rewrite it
    python scripts/build_manifest.py --check   # exit 1 if it is out of date (CI)

Run it after changing anything in mcp_oauth/ and commit the result with the change.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent.parent / "mcp_oauth"
sys.path.insert(0, str(PACKAGE))

from check_vendored import MANIFEST, package_files, sha256  # noqa: E402


def build() -> str:
    version = (PACKAGE / "VERSION").read_text().strip()
    files = {rel: sha256(PACKAGE / rel) for rel in package_files(PACKAGE)}
    return json.dumps({"version": version, "files": files}, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    content = build()
    path = PACKAGE / MANIFEST
    if args.check:
        if not path.is_file() or path.read_text() != content:
            print("mcp_oauth/MANIFEST.json is out of date: run python scripts/build_manifest.py", file=sys.stderr)
            return 1
        print("MANIFEST.json is up to date")
        return 0
    path.write_text(content)
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

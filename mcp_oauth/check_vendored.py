#!/usr/bin/env python3
"""Verify a vendored copy of mcp_oauth is byte-for-byte a released version.

    python <app>/vendor/mcp_oauth/check_vendored.py [<dir>] [--version 0.1.0]

<dir> defaults to the directory this script is in. Every file listed in MANIFEST.json (written
by MCheli/mcp-oauth's scripts/build_manifest.py at release) must be present with its SHA-256,
there must be no other files (VENDORED and __pycache__ aside), VERSION must match the manifest,
and with --version the manifest must be that version. Exit status 0 = OK, 1 = mismatch.

Standard library only, so app CI can run it with any Python 3.11+.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

MANIFEST = "MANIFEST.json"
UNHASHED = {MANIFEST, "VENDORED"}


def package_files(root: Path) -> list[str]:
    """Relative paths of the files that the manifest covers."""
    out = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        if "__pycache__" in path.parts or rel.endswith((".pyc", ".pyo")) or path.name == ".DS_Store":
            continue
        if rel in UNHASHED:
            continue
        out.append(rel)
    return out


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(root: Path, expected_version: str | None = None) -> list[str]:
    problems: list[str] = []
    manifest_path = root / MANIFEST
    if not manifest_path.is_file():
        return [f"{manifest_path} is missing"]
    manifest = json.loads(manifest_path.read_text())
    version = manifest.get("version")
    files: dict[str, str] = manifest.get("files", {})
    if expected_version and version != expected_version:
        problems.append(f"vendored version is {version}, expected {expected_version}")
    version_file = root / "VERSION"
    if version_file.is_file() and version_file.read_text().strip() != version:
        problems.append(f"VERSION says {version_file.read_text().strip()} but MANIFEST.json says {version}")
    present = set(package_files(root))
    for rel, digest in sorted(files.items()):
        if rel not in present:
            problems.append(f"missing: {rel}")
        elif sha256(root / rel) != digest:
            problems.append(f"modified: {rel}")
    for rel in sorted(present - set(files)):
        problems.append(f"not part of the release: {rel}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("dir", nargs="?", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--version", help="require this released version")
    args = parser.parse_args(argv)
    root = Path(args.dir)
    problems = check(root, args.version)
    if problems:
        print(f"mcp_oauth at {root} does not match its release:", file=sys.stderr)
        for p in problems:
            print(f"  {p}", file=sys.stderr)
        print("Re-vendor from MCheli/mcp-oauth with vendor.sh instead of editing the copy.", file=sys.stderr)
        return 1
    manifest = json.loads((root / MANIFEST).read_text())
    print(f"mcp_oauth {manifest['version']} at {root}: OK ({len(manifest['files'])} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

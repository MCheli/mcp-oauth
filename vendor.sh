#!/usr/bin/env bash
# Copy mcp_oauth/ into an app: ./vendor.sh [--allow-untagged] <target-dir>
#
# Creates <target-dir>/mcp_oauth (replacing an older copy) and writes <target-dir>/mcp_oauth/VENDORED
# naming the version, tag and commit it came from. Refuses to run from a checkout that isn't
# exactly a release tag (v*) or that has uncommitted changes in mcp_oauth/, unless
# --allow-untagged is given (local experiments only; check_vendored.py still verifies the copy
# against the manifest of whatever was copied).
#
# Afterwards, in the app:  python <target-dir>/mcp_oauth/check_vendored.py --version <version>
set -euo pipefail

allow_untagged=0
if [[ "${1:-}" == "--allow-untagged" ]]; then
  allow_untagged=1
  shift
fi
if [[ $# -ne 1 ]]; then
  echo "usage: $0 [--allow-untagged] <target-dir>" >&2
  exit 2
fi

src_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
target_parent="$1"
pkg="$src_root/mcp_oauth"
version="$(tr -d '[:space:]' < "$pkg/VERSION")"

if ! python3 "$src_root/scripts/build_manifest.py" --check >/dev/null; then
  echo "vendor.sh: mcp_oauth/MANIFEST.json is out of date; run scripts/build_manifest.py and commit" >&2
  exit 1
fi

commit="$(git -C "$src_root" rev-parse HEAD 2>/dev/null || echo unknown)"
tag="$(git -C "$src_root" describe --tags --exact-match HEAD 2>/dev/null || true)"
dirty="$(git -C "$src_root" status --porcelain -- mcp_oauth 2>/dev/null || true)"
if [[ $allow_untagged -eq 0 ]]; then
  if [[ "$tag" != "v$version" ]]; then
    echo "vendor.sh: HEAD is not tagged v$version (tag: ${tag:-none}); check out a release tag or pass --allow-untagged" >&2
    exit 1
  fi
  if [[ -n "$dirty" ]]; then
    echo "vendor.sh: uncommitted changes in mcp_oauth/; commit them or pass --allow-untagged" >&2
    exit 1
  fi
fi

mkdir -p "$target_parent"
dest="$(cd "$target_parent" && pwd)/mcp_oauth"
if [[ -e "$dest" && ! -f "$dest/MANIFEST.json" ]]; then
  echo "vendor.sh: $dest exists and is not a vendored mcp_oauth; refusing to replace it" >&2
  exit 1
fi
rm -rf "$dest"
mkdir -p "$dest"
(cd "$pkg" && find . -type f ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '.DS_Store' -print0 \
  | while IFS= read -r -d '' f; do
      mkdir -p "$dest/$(dirname "$f")"
      cp -p "$f" "$dest/$f"
    done)

{
  echo "Vendored from https://github.com/MCheli/mcp-oauth -- do not edit this copy."
  echo "version: $version"
  echo "tag: ${tag:-untagged}"
  echo "commit: $commit"
  if [[ -n "$dirty" ]]; then echo "warning: copied from a checkout with uncommitted changes"; fi
  echo "vendored-at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "update: ~/repos/mcp-oauth/vendor.sh <this-dir's-parent>   (after checking out the new tag)"
  echo "verify: python mcp_oauth/check_vendored.py --version $version"
} > "$dest/VENDORED"

python3 "$dest/check_vendored.py" "$dest" --version "$version"

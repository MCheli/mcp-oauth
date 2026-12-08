"""vendor.sh, check_vendored.py and the manifest."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VERSION = (ROOT / "mcp_oauth" / "VERSION").read_text().strip()


def run(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def test_manifest_is_up_to_date():
    r = run(sys.executable, "scripts/build_manifest.py", "--check")
    assert r.returncode == 0, r.stderr


@pytest.fixture
def vendored(tmp_path) -> Path:
    target = tmp_path / "app" / "vendor"
    r = run("bash", "vendor.sh", "--allow-untagged", str(target))
    assert r.returncode == 0, r.stderr
    (tmp_path / "app" / "__init__.py").write_text("")
    (target / "__init__.py").write_text("")
    return target / "mcp_oauth"


def test_vendored_copy_checks_out_and_imports_under_another_package(vendored, tmp_path):
    header = (vendored / "VENDORED").read_text()
    assert f"version: {VERSION}" in header
    assert "commit: " in header and "do not edit" in header
    r = run(sys.executable, str(vendored / "check_vendored.py"), "--version", VERSION)
    assert r.returncode == 0, r.stderr
    r = run(
        sys.executable,
        "-c",
        "from app.vendor.mcp_oauth import OAuthConfig, mount_mcp, current_email, __version__; print(__version__)",
        cwd=tmp_path,
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == VERSION


def test_modified_vendored_file_fails_the_check(vendored):
    path = vendored / "provider.py"
    path.write_text(path.read_text() + "\n# local tweak\n")
    r = run(sys.executable, str(vendored / "check_vendored.py"), str(vendored))
    assert r.returncode == 1
    assert "modified: provider.py" in r.stderr


def test_extra_and_missing_files_fail_the_check(vendored):
    (vendored / "extra.py").write_text("")
    (vendored / "ratelimit.py").unlink()
    r = run(sys.executable, str(vendored / "check_vendored.py"), str(vendored))
    assert r.returncode == 1
    assert "not part of the release: extra.py" in r.stderr
    assert "missing: ratelimit.py" in r.stderr


def test_wrong_expected_version_fails_the_check(vendored):
    r = run(sys.executable, str(vendored / "check_vendored.py"), str(vendored), "--version", "9.9.9")
    assert r.returncode == 1


def test_pycache_is_ignored(vendored):
    (vendored / "__pycache__").mkdir(exist_ok=True)
    (vendored / "__pycache__" / "x.cpython-313.pyc").write_bytes(b"x")
    r = run(sys.executable, str(vendored / "check_vendored.py"), str(vendored))
    assert r.returncode == 0, r.stderr


def test_vendor_refuses_to_replace_a_foreign_directory(tmp_path):
    (tmp_path / "mcp_oauth").mkdir()
    (tmp_path / "mcp_oauth" / "mine.py").write_text("")
    r = run("bash", "vendor.sh", "--allow-untagged", str(tmp_path))
    assert r.returncode == 1
    assert (tmp_path / "mcp_oauth" / "mine.py").exists()

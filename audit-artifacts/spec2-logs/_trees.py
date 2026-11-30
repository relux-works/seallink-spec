"""Select which reference-implementation tree the audit scripts run against.

* `S2L_TARGET=base` (default): the AUDITED base `draft16-audit-unsigned` @ 7b52364 (tree 98b54a1, identical to the
  requested 5a33f31). It is materialised read-only from git into a per-user temp cache via `git archive`, so the
  PoCs keep reproducing the vulnerabilities even though this branch carries the fixes.
* `S2L_TARGET=fixed`: this checkout's own `tools/`, `schemas/`, `vectors/`, `spec/` (the branch with the fixes).

No module from `tools/` is imported here, so callers can pick a tree before importing anything.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
AUDITED_BASE_COMMIT = "7b5236449cb53394e60ce0643bd79f3cc3486078"
AUDITED_BASE_TREE = "98b54a18e3d9f612a8268389e43eb93611cdb230"
_PATHS = ("tools", "schemas", "registry", "vectors", "spec", "profiles", "conformance")


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", REPO, *args], check=True, capture_output=True, text=True).stdout.strip()


def base_tree() -> str:
    """Return a directory holding the audited base tree (materialised once, then reused)."""
    try:
        tree = _git("rev-parse", f"{AUDITED_BASE_COMMIT}^{{tree}}")
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        sys.exit(f"audited base {AUDITED_BASE_COMMIT} unavailable ({exc}); run: git fetch origin draft16-audit-unsigned")
    if tree != AUDITED_BASE_TREE:
        sys.exit(f"audited base tree mismatch: {tree} != {AUDITED_BASE_TREE}")
    dest = os.path.join(tempfile.gettempdir(), f"seallink-spec2-logs-base-{AUDITED_BASE_TREE[:12]}")
    marker = os.path.join(dest, ".complete")
    if os.path.exists(marker):
        return dest
    shutil.rmtree(dest, ignore_errors=True)  # stale partial extraction
    tmp = tempfile.mkdtemp(prefix="seallink-spec2-logs-base-")
    archive = subprocess.run(["git", "-C", REPO, "archive", AUDITED_BASE_COMMIT, *_PATHS], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", tmp], input=archive, check=True)
    open(os.path.join(tmp, ".complete"), "w").close()
    try:
        os.replace(tmp, dest)
    except OSError:  # a concurrent run won the race; use its copy
        shutil.rmtree(tmp, ignore_errors=True)
    return dest


def target() -> str:
    t = os.environ.get("S2L_TARGET", "base")
    if t not in ("base", "fixed"):
        sys.exit(f"S2L_TARGET must be 'base' or 'fixed', got {t!r}")
    return t


def tree_for(t: str) -> str:
    return REPO if t == "fixed" else base_tree()

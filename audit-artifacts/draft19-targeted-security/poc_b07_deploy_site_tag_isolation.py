#!/usr/bin/env python3
"""PoC B-07 (BLOCKER): Tag-Isolation & Symlink-Boundary Breakdown in deploy-site.yml & build_site.py
(D19-FIX-19).

Defensive verification test proving four structural isolation defects:
  1. `deploy-site.yml` invokes `python3 -` (line 108) and `python3 -m pip install` (line 134)
     inside the checked-out tag working directory WITHOUT `-I`/`-P`, leaving CWD (`""`) at
     `sys.path[0]` (ahead of stdlib & site-packages).
  2. `tools/speclint.py:37-39` appends `$PWD/tools` to `sys.path` even when run from `trusted/tools/`,
     allowing untrusted modules in a tag's `tools/` to shadow optional stdlib/third-party imports.
  3. `.github/workflows/deploy-site.yml:48` omits `persist-credentials: false` on `actions/checkout`.
  4. `tools/build_site.py:1010-1012` calls `shutil.copytree(wk_src, out_dir / ".well-known", dirs_exist_ok=True)`
     with default `symlinks=False`, dereferencing symlinks pointing outside `well-known/` into published output.

Refs:
  - .github/workflows/deploy-site.yml:48, 108-125, 134, 137
  - .github/workflows/release.yml:50, 70
  - tools/speclint.py:37-39
  - tools/build_site.py:1010-1012

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    dep_yml = (REPO_ROOT / ".github/workflows/deploy-site.yml").read_text(encoding="utf-8")
    speclint_src = (REPO_ROOT / "tools/speclint.py").read_text(encoding="utf-8")
    build_site_src = (REPO_ROOT / "tools/build_site.py").read_text(encoding="utf-8")

    # 1. Static check of workflow & tool invocations
    assert 'python3 - "${TAG}" "${BARE_VER}"' in dep_yml, "Expected non-isolated python3 - in deploy-site.yml"
    assert "python3 -m pip install" in dep_yml, "Expected non-isolated python3 -m pip in deploy-site.yml"
    assert "persist-credentials: false" not in dep_yml, "Expected missing persist-credentials: false in deploy-site.yml"
    assert '_ROOT_TOOLS = str(ROOT / "tools")' in speclint_src and "sys.path.append(_ROOT_TOOLS)" in speclint_src, "Expected sys.path.append(ROOT/'tools') in speclint.py"
    assert 'shutil.copytree(wk_src, out_dir / ".well-known", dirs_exist_ok=True)' in build_site_src

    # 2. Benign isolated-dir check: python3 without -I/-P puts CWD at sys.path[0] (positive) vs -I omits CWD (negative)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        p_non_iso = subprocess.check_output(
            [sys.executable, "-c", "import sys; print(sys.path[0])"], cwd=tmp, text=True
        ).strip()
        p_iso = subprocess.check_output(
            [sys.executable, "-I", "-c", "import sys; print('' in sys.path or str(__import__('pathlib').Path.cwd()) in sys.path)"],
            cwd=tmp, text=True,
        ).strip()
        assert p_non_iso == "", f"[POS-1] Expected empty string (CWD) at sys.path[0], got {p_non_iso!r}"
        assert p_iso == "False", f"[NEG-1] Expected CWD absent under -I, got {p_iso!r}"
        print(f"[POS-1] Non-isolated python3 puts CWD ({p_non_iso!r}) at sys.path[0]; [NEG-1] -I excludes CWD ({p_iso})")

        # 3. Benign symlink dereference check mirroring build_site.py:1012
        outside = tmp / "outside_sentinel.txt"
        outside.write_text("OUTSIDE_REPO_SENTINEL", encoding="utf-8")
        wk_src = tmp / "well-known"
        wk_src.mkdir()
        (wk_src / "linked.txt").symlink_to(outside)
        out_dir = tmp / "site"
        out_dir.mkdir()

        # Positive control: exact build_site.py:1012 copytree call dereferences symlink outside well-known/
        shutil.copytree(wk_src, out_dir / ".well-known", dirs_exist_ok=True)
        copied = out_dir / ".well-known" / "linked.txt"
        assert copied.is_file() and not copied.is_symlink()
        assert copied.read_text(encoding="utf-8") == "OUTSIDE_REPO_SENTINEL"
        print("[POS-2] build_site.py:1012 shutil.copytree(..., symlinks=False) dereferenced symlink outside well-known/")

        # Negative control: checking is_symlink() rejects symlink before copy
        has_symlink = any(p.is_symlink() for p in wk_src.rglob("*"))
        assert has_symlink is True
        print("[NEG-2] Explicit symlink guard detects symlink inside well-known/ before copy")

    print("PASS: B-07 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

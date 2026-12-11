#!/usr/bin/env python3
"""
Standalone counterexample test for H-S1-11 (Badge II, tier-3):
Broken schema pointer `schemas/migration.schema.json#/$defs/MigrationExportBundle` in
`spec/SPEC-01-wire-and-crypto.md` §7 Step 9b.4 L246. The file `schemas/migration.schema.json`
does not exist; the actual definition is `schemas/invocation.schema.json#/$defs/MigrationExportBundle`.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path


def _find_repo_root() -> Path:
    env = os.environ.get("SEALLINK_REPO_ROOT")
    if env:
        return Path(env).resolve()
    cur = Path(__file__).resolve()
    for p in [cur.parent, *cur.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd().resolve()
    return Path("/home/agent/seallink-spec").resolve()


REPO_ROOT = _find_repo_root()


def test_regression_control() -> None:
    """The real definition MigrationExportBundle DOES exist in schemas/invocation.schema.json
    and registry/object-types.json points to existing schema files."""
    inv = json.loads((REPO_ROOT / "schemas" / "invocation.schema.json").read_text(encoding="utf-8"))
    assert "MigrationExportBundle" in inv.get("$defs", {})

    ot = json.loads((REPO_ROOT / "registry" / "object-types.json").read_text(encoding="utf-8"))
    for entry in ot["types"]:
        sfile = entry["schema"].split("#", 1)[0]
        assert (REPO_ROOT / sfile).is_file(), f"Missing schema file in object-types.json: {sfile}"


def test_demonstration_gap() -> None:
    """Every `schemas/<file>.schema.json#/$defs/<Def>` reference in SPEC-01 MUST resolve to an
    existing schema file and `$defs` entry."""
    spec01 = (REPO_ROOT / "spec" / "SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
    refs = sorted(set(re.findall(r"schemas/[a-z0-9_-]+\.schema\.json(?:#/\$defs/[A-Za-z0-9_]+)?", spec01)))
    broken: list[str] = []
    for ref in refs:
        if "#" in ref:
            sfile, ptr = ref.split("#", 1)
            def_name = ptr.split("/")[-1]
        else:
            sfile, def_name = ref, None
        spath = REPO_ROOT / sfile
        if not spath.is_file():
            broken.append(f"{ref} (file does not exist)")
            continue
        if def_name is not None:
            doc = json.loads(spath.read_text(encoding="utf-8"))
            if def_name not in doc.get("$defs", {}):
                broken.append(f"{ref} ($defs/{def_name} missing)")
    assert not broken, f"H-S1-11 CONFIRMED (Badge II, tier-3): broken schema pointer(s) in SPEC-01: {broken}"


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"GAP DEMONSTRATED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN GAP TEST: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: gap did not reproduce on this codebase.", file=sys.stderr)
    sys.exit(3)

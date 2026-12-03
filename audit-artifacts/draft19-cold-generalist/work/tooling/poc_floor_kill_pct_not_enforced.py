#!/usr/bin/env python3
"""PoC (conformance tooling, LOW): `conformance/floor.json` advertises mutation kill-rate floors that no tool reads.

Citations
  conformance/floor.json:2        description: "Minimum monotonic conformance floors enforced by tools/speclint.py and
                                  tools/mutation_audit.py"
  conformance/floor.json:45-64    `mutation_min_kill_pct` (full 100.0; vectors_only verifier 98.5..99.5; ref "all": 24.0)
  tools/mutation_audit.py:154-160 `_load_min_sites_floor()` reads ONLY `mutation_min_sites`
  tools/mutation_audit.py:1494    exit status depends solely on the CLI flag `--min-kill-pct`
  tools/speclint.py:2087-2105     floor checks: counts only (and a non-int / missing key silently disables its check)
  .github/workflows/ci.yml:91-117 the real thresholds are YAML literals; there is no `--vectors-only` job for `ref` at all
Exit 0 + CONFIRMED when no consumer of `mutation_min_kill_pct` exists in tools/ or workflows.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=_repo_root())
    repo = ap.parse_args().repo
    floor = json.load(open(os.path.join(repo, "conformance", "floor.json"), encoding="utf-8"))
    print("floor.json description:", floor.get("description"))
    print("floor.json mutation_min_kill_pct:", json.dumps(floor.get("mutation_min_kill_pct")))
    consumers = []
    files = sorted(glob.glob(os.path.join(repo, "tools", "*.py")) + glob.glob(os.path.join(repo, ".github", "workflows", "*.yml"))
                   + glob.glob(os.path.join(repo, "conformance", "**", "*.py"), recursive=True))
    for p in files:
        for i, ln in enumerate(open(p, encoding="utf-8"), 1):
            if "mutation_min_kill_pct" in ln or '"vectors_only"' in ln and "floor" in ln:
                consumers.append((os.path.relpath(p, repo), i, ln.strip()[:100]))
    print(f"readers of `mutation_min_kill_pct` across {len(files)} tool/workflow files: {consumers or 'NONE'}")
    wf = open(os.path.join(repo, ".github", "workflows", "ci.yml"), encoding="utf-8").read()
    ref_vo_job = "--target ref" in wf and "--vectors-only" in wf and "target: [ref" not in wf.split("vectors_only_mutation_audit")[1]
    has_ref_vo = '--target ref --mode' in wf.split("vectors_only_mutation_audit")[1] or 'target "ref"' in wf.split("vectors_only_mutation_audit")[1]
    print(f"CI has a `--vectors-only` job for target `ref` (floor says ref all >= 24.0): {has_ref_vo}")
    print()
    if not consumers and not has_ref_vo and "mutation_min_kill_pct" in floor:
        print("CONFIRMED: floor.json's kill-rate floors (incl. the only stated bound for `ref --vectors-only`) are read by no tool or workflow; "
              "the thresholds that actually gate CI are YAML literals that can change without touching floor.json")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())

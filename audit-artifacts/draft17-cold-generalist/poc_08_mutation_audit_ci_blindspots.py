#!/usr/bin/env python3
"""PoC for MEDIUM-05: CI & Release Mutation Audit False Assurances.

Quantifies empirical blind spots in .github/workflows/{ci,release}.yml,
conformance/floor.json, and tools/mutation_audit.py:
  1. CI & Release exclude `--mode logic` (`and` <-> `or`), leaving 2,576 / 5,025 (51.3%)
     of all enumerated mutation sites untested. On `adapter --mode logic`, 51 / 196
     mutants survive completely (74.0% killed; only 72/196 = 36.7% semantic_fail),
     including `nc_rpc_adapter.py:1795` (cold 0x13 `b2_txd` discovery!).
  2. CI & Release omit `--strict-semantic`, counting uncaught RuntimeError / TypeError
     crashes as "killed". On `adapter --mode refusal-return`, enabling `--strict-semantic`
     drops the kill rate from 100.0% (12/12) to 66.7% (8/12).
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _run(cmd: list[str]) -> str:
    p = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    return (p.stdout + p.stderr).strip()


def main() -> None:
    ci_yml = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    rel_yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    floor = json.loads((ROOT / "conformance" / "floor.json").read_text(encoding="utf-8"))

    # 1. Confirm CI/Release exclude logic mode and omit --strict-semantic
    assert "mode: [refusal-return, wrong-code, boundary]" in ci_yml
    assert "mode: [refusal-return, wrong-code, boundary]" in rel_yml
    assert "--strict-semantic" not in ci_yml
    assert "--strict-semantic" not in rel_yml
    for tgt, modes in floor["mutation_min_sites"].items():
        assert "logic" not in modes, f"Unexpected logic floor on {tgt}"

    # 2. Enumerate total sites across all targets/modes
    out_list = _run([sys.executable, "tools/mutation_audit.py", "--list-sites", "--mode", "all"])
    print("=== [1] Mutation Site Inventory (--mode all) ===")
    print(out_list)
    logic_counts = [int(m) for m in re.findall(r"\|\s*logic\s*:\s*(\d+)", out_list)]
    total_m = re.search(r"Enumerated\s+(\d+)\s+mutation sites", out_list)
    assert total_m and logic_counts
    total_sites = int(total_m.group(1))
    logic_sites = sum(logic_counts)
    print(f"=> Untested logic sites: {logic_sites}/{total_sites} ({100.0 * logic_sites / total_sites:.1f}%)\n")

    # 3. Adapter refusal-return WITH --strict-semantic (CI runs without it -> 100%, with it -> 66.7%)
    out_strict = _run([
        sys.executable, "tools/mutation_audit.py",
        "--target", "adapter", "--mode", "refusal-return",
        "--strict-semantic", "--min-sites", "1", "--min-kill-pct", "0",
    ])
    print("=== [2] Adapter refusal-return WITH --strict-semantic ===")
    print(out_strict)
    assert "8/12 killed (66.7%)" in out_strict

    # 4. Adapter logic mode (excluded from CI)
    out_logic = _run([
        sys.executable, "tools/mutation_audit.py",
        "--target", "adapter", "--mode", "logic",
        "--min-sites", "1", "--min-kill-pct", "0",
    ])
    print("\n=== [3] Adapter logic mode (excluded from CI) ===")
    lines = out_logic.splitlines()
    print("\n".join(lines[:12]))
    print(f"... ({len(lines)} total lines)")
    assert "not_killed=51" in out_logic
    assert "L 1795" in out_logic

    print("\nCONFIRMED MEDIUM-05: CI '100% kill bar' omits 51.3% of enumerated sites (logic mode)")
    print("and omits --strict-semantic, masking real test gaps in nc_rpc_adapter.py.")


if __name__ == "__main__":
    main()

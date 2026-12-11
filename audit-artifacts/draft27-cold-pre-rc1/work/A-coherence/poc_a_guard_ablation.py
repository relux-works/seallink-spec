#!/usr/bin/env python3
"""PoC (slice A, task 4): do any pinned rows depend on the D27-FIX-01 *runtime* guards of tools/seallink_verifier.py?

Each ablation re-loads the reference verifier from an exactly-patched copy of its source (every patch asserts its
target text occurs exactly once), registers it as `seallink_verifier`, then executes every row of S1/S2/S3 through
build_security_suite.execute_security_case and every refusal-matrix row through build_refusal_matrix.execute_matrix_case
(mirroring speclint: core rows get enabled_modules=["core"]).  Results are compared with the guard-on baseline and
with the pinned expectations.

Ablations:
  G1  D27-FIX-01(1)  forbid legacy opreturn_hex fallback when outputs == {}          (verifier.py:3269-3270)
  G2  D27-FIX-01(3)  persisted root_recent_height == blocks[root.recent_block] check  (verifier.py:22345-22347)
  G3  D27-FIX-01(4)  1-to-1 reservation<->settlement reconciliation on append/replay  (verifier.py:1747-1748)
  G3b D27 from_dict: ANY ValueError in seeded initial_entries -> store_readable=False  (verifier.py:1273-1278, d26 only mapped ACTION_UNSUPPORTED)
  XP  not a guard: replace the reference's SPEC-02:68 "merge all sources" OP_RETURN collection by the RUNNERS.md:133
      "strict precedence opreturns[] > 6a outputs{} > opreturn_hex" rule (verifier.py:3210-3282)

Usage:  python -I poc_a_guard_ablation.py            (driver: runs baseline + G1 + G2 + G3 + G3b sequentially)
        python -I poc_a_guard_ablation.py --worker X --out F.json

RESULT: CONFIRMED  if any pinned row changes outcome when a guard is removed (=> its expected verdict depends on a
                   rule that must then be located in the normative corpus);
        REFUTED    if no pinned row depends on any of the guards (=> the guards are untested by pinned rows).
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
import subprocess
import sys
import time

WT = os.environ.get("SEALLINK_WT", "/home/agent/seallink-spec-d27-cold-ced2a8-a")
HERE = os.path.dirname(os.path.abspath(__file__))
OUTDIR = os.environ.get("ABLATION_OUT", os.path.join(HERE, "out"))

PATCHES = {
    "G1": [("        if isinstance(opret_hex, str) and opret_hex and outs_d != {}:\n",
            "        if isinstance(opret_hex, str) and opret_hex:\n")],
    "G2": [("        if root_recent_height is not None and root_recent_h != int(root_recent_height):\n            return fail\n",
            "        pass  # ABLATED G2\n")],
    "G3": [("                    if len(slines_chk) != len(r_map_chk) or s_map_chk != r_map_chk:\n                        raise ValueError(\"WIRE_MEMBER\")\n",
            "                    pass  # ABLATED G3\n")],
    # XP: RUNNERS.md:133 / chainview.schema.json "strict precedence opreturns[] > 6a outputs{} > opreturn_hex"
    #     instead of the reference's SPEC-02:68 "merge ALL materialized sources" (cross-record tx merge untouched).
    "XP": [("    def _collect_rec_opreturns(rec: dict[str, Any]) -> list[dict[str, Any]]:\n",
            "    def _collect_rec_opreturns(rec: dict[str, Any]) -> list[dict[str, Any]]:\n"
            "        _m = Tier1Verifier._collect_rec_opreturns_merge\n"
            "        if isinstance(rec.get('opreturns'), list) and rec['opreturns']:\n"
            "            _r = _m({'opreturns': rec['opreturns']})\n"
            "            if _r:\n"
            "                return _r\n"
            "        if isinstance(rec.get('outputs'), dict):\n"
            "            _r = _m({'outputs': rec['outputs']})\n"
            "            if _r:\n"
            "                return _r\n"
            "        return _m({k: rec[k] for k in ('opreturn_hex', 'opreturn_value_sat', 'outputs') if k in rec})\n\n"
            "    @staticmethod\n"
            "    def _collect_rec_opreturns_merge(rec: dict[str, Any]) -> list[dict[str, Any]]:\n")],
    "G3b": [("            except ValueError:\n                j.store_readable = False\n                break\n        if \"pos\" in cfg:\n",
             "            except ValueError as exc:\n                if str(exc) == \"ACTION_UNSUPPORTED\":\n                    j.store_readable = False\n                    break\n                raise\n        if \"pos\" in cfg:\n")],
}


def load_patched_verifier(ablate: str) -> None:
    sys.path.insert(0, os.path.join(WT, "tools"))
    os.chdir(WT)
    src = open(os.path.join(WT, "tools", "seallink_verifier.py"), encoding="utf-8").read()
    for old, new in PATCHES.get(ablate, []):
        n = src.count(old)
        if n != 1:
            raise SystemExit(f"patch target for {ablate} occurs {n} times")
        src = src.replace(old, new)
    spec = importlib.util.spec_from_loader("seallink_verifier", loader=None, origin=os.path.join(WT, "tools", "seallink_verifier.py"))
    mod = importlib.util.module_from_spec(spec)
    mod.__file__ = os.path.join(WT, "tools", "seallink_verifier.py")
    sys.modules["seallink_verifier"] = mod
    exec(compile(src, mod.__file__, "exec"), mod.__dict__)


def worker(ablate: str, out: str) -> None:
    load_patched_verifier(ablate)
    import build_security_suite as bss  # noqa: E402  (imports the patched seallink_verifier)
    import build_refusal_matrix as rm  # noqa: E402
    assert sys.modules["seallink_verifier"] is bss.sv
    res: dict[str, list] = {}
    t0 = time.time()
    for short, fn in (("S1", "security-conformance-01-wire-identity-origin.json"),
                      ("S2", "security-conformance-02-logs-contracts-spv.json"),
                      ("S3", "security-conformance-03-grants-sessions-modules.json")):
        doc = json.load(open(os.path.join(WT, "vectors", fn)))
        for i, c in enumerate(doc["cases"]):
            rc = c
            if c.get("module") == "core" and "enabled_modules" not in c.get("inputs", {}):
                rc = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
            try:
                got = list(bss.execute_security_case(copy.deepcopy(rc)))
            except Exception as e:  # noqa: BLE001
                got = ["EXCEPTION", f"{type(e).__name__}:{str(e)[:80]}"]
            res[f"{short}:{i + 7}"] = [c["id"], [c["expected_verdict"], c.get("expected_refusal")], got]
        del doc
    mx = json.load(open(os.path.join(WT, "vectors", "refusal-coverage-matrix.json")))
    for i, c in enumerate(mx["cases"]):
        rc = c
        if c.get("module") == "core" and "enabled_modules" not in c.get("inputs", {}):
            rc = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
        try:
            got_c = rm.execute_matrix_case(copy.deepcopy(rc))
            got = ["REFUSE" if got_c else "ADMIT", got_c]
        except Exception as e:  # noqa: BLE001
            got = ["EXCEPTION", f"{type(e).__name__}:{str(e)[:80]}"]
        res[f"MX:{c['code']}#{i}"] = [c["code"], ["REFUSE", c["expected_refusal"]], got]
    json.dump({"ablate": ablate, "secs": round(time.time() - t0, 1), "rows": res}, open(out, "w"))


def driver() -> int:
    os.makedirs(OUTDIR, exist_ok=True)
    py = sys.executable
    runs = ["none", "G1", "G2", "G3", "G3b", "XP"]
    data = {}
    for a in runs:
        out = os.path.join(OUTDIR, f"ablation_{a}.json")
        if not os.path.exists(out):
            t = time.time()
            subprocess.run([py, "-I", os.path.abspath(__file__), "--worker", a, "--out", out], check=True,
                           env={**os.environ, "PYTHONHASHSEED": "1"})
            print(f"[{a}] done in {time.time() - t:.0f}s", flush=True)
        data[a] = json.load(open(out))["rows"]
    base = data["none"]
    mism = [(k, v) for k, v in base.items() if v[1] != v[2]]
    print(f"baseline rows={len(base)} mismatches_vs_pinned={len(mism)}")
    for k, v in mism[:20]:
        print("   BASELINE MISMATCH", k, v)
    any_dep = False
    for a in runs[1:]:
        diff = [(k, base[k], data[a][k]) for k in base if data[a][k][2] != base[k][2]]
        print(f"\n=== ablation {a}: rows whose outcome changes when the guard is removed: {len(diff)}")
        for k, b, x in diff:
            print(f"   {k:16s} {b[0][:70]:70s} pinned={tuple(b[1])} guard-on={tuple(b[2])} guard-off={tuple(x[2])}")
        any_dep = any_dep or bool(diff)
    print("\nRESULT: CONFIRMED" if any_dep else "\nRESULT: REFUTED")
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--worker")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.worker:
        worker(a.worker, os.path.abspath(a.out))
    else:
        sys.exit(driver())

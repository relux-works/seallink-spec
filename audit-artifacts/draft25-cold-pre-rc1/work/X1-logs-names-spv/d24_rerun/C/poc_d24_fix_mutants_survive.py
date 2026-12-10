#!/usr/bin/env python3
"""C-04 PoC: the D24-FIX-04 / D24-FIX-06 code changes are not pinned by any vector.

Each mutant re-introduces the draft.23 behaviour of one claimed fix in a SCRATCH copy of tools/ (the repo is never
modified), then replays every log-related security-conformance vector (the 532 cases that carry a 0x14 checkpoint,
log_ctx or TEA) through the mutated reference.  A mutant that leaves all 532 outcomes unchanged is not detected by the
published vectors.  Mutants:
  M1 F-22(2)  same-block 0x0b:  `int(inc_h) >= max_break_inclusion_height` -> `>`   (SPEC-05:218(iii) strict <)
  M2 F-22(1)  K1 smuggling:     rec_b signature window back to [h_a, h_intro] even with rec_b_inclusion
  M3 F-36(1)  cold-start peaks: accept a consistency-only presenter at seq == max_seq + 1 with untracked peaks (draft.23 :194)
  M4 F-36(2)  is_head gating:   stale `seq < max_seq` refused regardless of is_head (SPEC-05:189/:199)
  M5 L-8      superfluous proof: stop validating a supplied-but-unrequired head_consistency_proof (SPEC-05:195)
  M6 F-01     L1_zombie binding: drop `prev_log_outpoint == (cp_prev_txid, vout)` and `seq > cp_prev.seq` (SPEC-05:225)
  M7 D24-FIX-07 post-break h_seg scoping by log_root_height removed (chain scan + durable min_log_root_height)
  M9 D24-FIX-02 (ii) pre-TEA successor-epoch items refused outright (instead of the own-spine rule)
  M10 D24-FIX-02 (i) non-exact same-epoch item at seq == TEA.seq no longer refused
  M11 D24-FIX-02 (i)/(ii) h_item <= h_head no longer enforced
Usage (repo root): venv python -P -s <this file>      (spawns one child per mutant; ~25 s each)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
SCR = "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/mutants"
CASES = "/tmp/claude-1001/s/511564478008/scratchpad/c-slice/log_cases.json"

MUTANTS = {
    "M1-F22-same-block": [(
        "if inc_h is not None and int(inc_h) >= max_break_inclusion_height:",
        "if inc_h is not None and int(inc_h) > max_break_inclusion_height:")],
    "M2-F22-K1-window": [
        ("rec_b, None if seq_ib2 is not None else h_a, h_rb_hi2, exact_intro_height=(seq_ib2 is not None)",
         "rec_b, h_a, h_rb_hi2, exact_intro_height=(seq_ib2 is not None)"),
        ("rec_b, None if seq_ib_abs is not None else h_a, h_rb_hi, exact_intro_height=(seq_ib_abs is not None)",
         "rec_b, h_a, h_rb_hi, exact_intro_height=(seq_ib_abs is not None)"),
        ("rec_b, None if seq_ib_inc is not None else h_a, h_rb_chk, exact_intro_height=(seq_ib_inc is not None)",
         "rec_b, h_a, h_rb_chk, exact_intro_height=(seq_ib_inc is not None)")],
    "M3-F36-peaks-rewrite": [(
        "                if not used_compact_hip:\n                    ok_rp, rp_obj = (",
        "                if not used_compact_hip and p[\"seq\"] == ex_max_seq + 1 and eff_peaks is None and head_inclusion_proof is None and reorg_prev_checkpoint is None:\n"
        "                    if not _valid_consistency_proof(head_consistency_proof, prev_sz, new_sz, ex_cr, p[\"checkpoints_root\"]):\n"
        "                        return VerifierResult(\"REFUSE\", \"CHAIN_FRAME_INVALID\")\n"
        "                    used_compact_hip = True\n"
        "                if not used_compact_hip:\n                    ok_rp, rp_obj = (")],
    "M4-F36-is_head-gating": [(
        "if is_head and p[\"seq\"] < ex_head[\"max_seq\"] and not _allow_historical_below_head and not allow_freeze_rollback:",
        "if p[\"seq\"] < ex_head[\"max_seq\"] and not _allow_historical_below_head and not allow_freeze_rollback:")],
    "M5-L8-superfluous": [(
        "elif not _skip_uncommitted_head_jump and p[\"seq\"] > ex_max_seq and head_consistency_proof is not None:",
        "elif False:")],
    "M7-F07-no-hseg-scoping": [
        ("            if log_root_height is not None and pb_h_seg is not None and log_root_height < int(pb_h_seg):\n                continue\n", ""),
        ("                if cl_min_rh is not None and log_root_height is not None and log_root_height < int(cl_min_rh):\n                    continue\n", "")],
    "M9-F02-preTEA-refuse-all": [(
        "            elif _allow_pre_tea_ancestor:\n                assert log_id in valid_pred_lids\n",
        "            elif _allow_pre_tea_ancestor:\n                return VerifierResult(\"REFUSE\", \"CHAIN_FRAME_INVALID\")\n")],
    "M10-F02-seq-eq-TEA-nonexact": [(
        "            elif p[\"seq\"] == trusted_epoch_anchor[\"seq\"]:\n                return VerifierResult(\"REFUSE\", \"CHAIN_FRAME_INVALID\")\n", "")],
    "M11-F02-h_item-gt-h_head": [(
        "            if h_cp > h_head:\n                return False, proof_err, {}\n", "")],
    "M6-F01-binding": [
        ("                            or np_r[\"prev_log_outpoint\"] != {\"txid\": cp_prev_txid, \"vout\": exp_vout_r}\n                            or np_r[\"seq\"] <= pp_c[\"seq\"]\n",
         "")],
}

CHILD = r'''
import copy, json, os, sys
mdir, cases_path = sys.argv[1], sys.argv[2]
os.environ["SEALLINK_ROOT"] = sys.argv[3]
sys.path.insert(0, os.path.join(mdir, "tools"))
os.chdir(sys.argv[3])
import build_security_suite as bss, build_refusal_matrix, speclint  # noqa
import seallink_verifier as sv
assert sv.__file__.startswith(mdir), sv.__file__
cases = json.load(open(cases_path))
diff = []
for c in cases:
    try:
        got = bss.execute_security_case(copy.deepcopy(c))
    except Exception as e:
        got = ("EXC", type(e).__name__)
    if got != (c["expected_verdict"], c["expected_refusal"]):
        diff.append(c["id"])
print(json.dumps({"n": len(cases), "killed_by": diff[:5], "n_diff": len(diff)}))
'''


def main() -> int:
    if not os.path.exists(CASES):
        sys.path.insert(0, HERE)
        import c24lib as L
        L.load_case("d19-mc5-sri-cross-handover-tea-admit")
    os.makedirs(SCR, exist_ok=True)
    child = os.path.join(SCR, "child.py")
    open(child, "w").write(CHILD)
    survivors = []
    for name, edits in MUTANTS.items():
        mdir = os.path.join(SCR, name)
        shutil.rmtree(mdir, ignore_errors=True)
        shutil.copytree(os.path.join(REPO, "tools"), os.path.join(mdir, "tools"), ignore=shutil.ignore_patterns("__pycache__"))
        for sub in ("registry", "schemas", "conformance/schemas", "profiles", "spec", "vectors/RUNNERS.md"):
            src_p, dst_p = os.path.join(REPO, sub), os.path.join(mdir, sub)
            os.makedirs(os.path.dirname(dst_p), exist_ok=True)
            if os.path.isdir(src_p):
                shutil.copytree(src_p, dst_p)
            elif os.path.exists(src_p):
                shutil.copy2(src_p, dst_p)
        vf = os.path.join(mdir, "tools", "seallink_verifier.py")
        src = open(vf).read()
        for old, new in edits:
            n = src.count(old)
            if n < 1:
                print(f"{name}: anchor not found -> abort")
                return 2
            src = src.replace(old, new)
        open(vf, "w").write(src)
        r = subprocess.run([sys.executable, "-P", "-s", child, mdir, CASES, REPO], capture_output=True, text=True)
        line = (r.stdout.strip().splitlines() or ["{}"])[-1]
        try:
            res = json.loads(line)
        except json.JSONDecodeError:
            print(name, "child error:", r.stderr[-800:])
            return 2
        status = "SURVIVES" if res["n_diff"] == 0 else f"killed by {res['n_diff']} ({', '.join(res['killed_by'])})"
        print(f"{name:24s} replayed {res['n']} vectors -> {status}")
        if res["n_diff"] == 0:
            survivors.append(name)
    print(f"surviving mutants: {len(survivors)}/{len(MUTANTS)}: {survivors}")
    if survivors:
        print("RESULT: CONFIRMED  claimed D24 log fixes are not pinned by any vector: " + ", ".join(survivors) + " leave all 532 log vectors unchanged")
        return 0
    print("RESULT: NOT-CONFIRMED  every mutant is killed by at least one vector")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED  error {type(e).__name__}: {e}")
        sys.exit(2)

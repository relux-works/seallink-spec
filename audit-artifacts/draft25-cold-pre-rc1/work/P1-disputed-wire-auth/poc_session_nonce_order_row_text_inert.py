#!/usr/bin/env python3
"""P1-04 PoC: S3:617 `d19-mc6-so-missing-leaf-grant-before-nonce-refuse` (session-open: missing leaf grant must refuse
SESSION_INVALID BEFORE the replay-nonce check) discriminates the ordering ONLY under the reference's unstated reading of
JournalSeed.nonces (key = bare nonce). Under RUNNERS.md:103 ({"<scope>": nonce}) its seed {c301..(request nonce): f14e..}
records nonce f14e.. in scope c301.., which is neither this request's leaf grant nor its nonce -> the seed is inert, so a
text-literal verifier passes the row whatever its check order (the Rust clean-room passes it "by luck").

Mutant M = reference with the session-open nonce check moved BEFORE the proof_path grant lookup (SPEC-06:179 order violated).
  correct ref, published seed                -> ADMIT (row passes)
  M, published seed (reference reading)       -> REFUSE SESSION_STEP_MISMATCH (row kills M)
  M, seed removed  (= text-literal meaning)    -> ADMIT (M survives)
  M, {leaf_grant_id: nonce} (RUNNERS encoding of 'this nonce already used on this grant') -> ADMIT (M survives; seed ignored)
Usage: poc_session_nonce_order_row_text_inert.py [checkout]. Exit 0 CONFIRMED / 1 NOT-CONFIRMED / 2 error."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import p1common as P  # noqa: E402

OLD = '''        if root_gid not in grants_by_id or grant_id not in grants_by_id:
            return VerifierResult("REFUSE", "SESSION_INVALID")
        # L5-L11: Per-grant nonce scoping (+ legacy bare nonce fallback)
        if (grant_id, sp["nonce"]) in journal.nonces or sp["nonce"] in journal.nonces:
            return VerifierResult("REFUSE", "INVOKE_REPLAY")
'''
NEW = '''        if (grant_id, sp["nonce"]) in journal.nonces or sp["nonce"] in journal.nonces:
            return VerifierResult("REFUSE", "INVOKE_REPLAY")
        if root_gid not in grants_by_id or grant_id not in grants_by_id:
            return VerifierResult("REFUSE", "SESSION_INVALID")
'''


def variants(c):
    step = c["inputs"]["steps"][0]
    n = step["session_open"]["payload"]["nonce"]
    leaf = step["session_open"]["payload"]["proof_path"][-1]["grant_id"]
    out = {"published": c}
    cc = copy.deepcopy(c); cc["inputs"]["journal"].pop("nonces"); out["seed removed"] = cc
    cc = copy.deepcopy(c); cc["inputs"]["journal"]["nonces"] = {leaf: n}; out["{leaf_grant_id: nonce} (RUNNERS:103)"] = cc
    return out


def main() -> None:
    if "--dump" in sys.argv:
        if "--mutant" in sys.argv:
            P.load_patched_reference([(OLD, NEW)])
        c = P.case_at("S3", 617, "d19-mc6-so-missing-leaf-grant-before-nonce-refuse")
        print(json.dumps({k: list(P.run_case(v)) for k, v in variants(c).items()}))
        return
    print("== Text")
    P.quote("spec/SPEC-06-grants-and-delegation.md", "`proof_path` lookup (missing `proof_path` grant -> `SESSION_INVALID`), per-grant `(grant_id, nonce)` replay", 20)
    P.quote("vectors/RUNNERS.md", '`nonces`: map `{ "<scope>": Hex64 }`', 110)
    c = P.case_at("S3", 617, "d19-mc6-so-missing-leaf-grant-before-nonce-refuse")
    step = c["inputs"]["steps"][0]
    sp = step["session_open"]["payload"]
    (k, v), = c["inputs"]["journal"]["nonces"].items()
    bundle_ids = []
    import seallink_ref as sl
    for g in step["bundle"]["grants"]:
        bundle_ids.append(sl.object_id(g["payload"]))
    print(f"== S3:617 module={c['module']} step want={step['want_verdict']}/{step['want_refusal']}")
    print(f"   request nonce {sp['nonce'][:16]}.. ; proof_path = {[p['grant_id'][:12] for p in sp['proof_path']]} ; bundle grants = {[b[:12] for b in bundle_ids]}")
    print(f"   journal.nonces = {{{k[:16]}..: {v[:16]}..}}: key==request nonce {k == sp['nonce']}, key==leaf grant {k == sp['proof_path'][-1]['grant_id']}, value==request nonce {v == sp['nonce']}")
    res = {}
    for mode in ("correct", "mutant"):
        cmd = [sys.executable, "-P", "-s", os.path.abspath(__file__), str(P.ROOT), "--dump"] + (["--mutant"] if mode == "mutant" else [])
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        if out.returncode != 0:
            raise RuntimeError(out.stderr[-2000:])
        res[mode] = json.loads(out.stdout.strip().split("\n")[-1])
        for lab, r in res[mode].items():
            print(f"   {mode:8s} reference, {lab:42s} -> {tuple(r)}")
    ok = (res["correct"]["published"] == ["ADMIT", None] and res["correct"]["seed removed"] == ["ADMIT", None]
          and res["mutant"]["published"][0] == "REFUSE" and res["mutant"]["seed removed"] == ["ADMIT", None]
          and res["mutant"]["{leaf_grant_id: nonce} (RUNNERS:103)"] == ["ADMIT", None])
    P.finish(ok, "S3:617 pins the SESSION_INVALID-before-INVOKE_REPLAY order only under the reference's bare-nonce-key reading; "
                 "under the RUNNERS:103 reading its nonce seed is inert and the order mutant survives")


P.guard(main)

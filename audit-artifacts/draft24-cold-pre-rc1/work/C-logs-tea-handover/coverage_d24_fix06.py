#!/usr/bin/env python3
"""Vector coverage of the five D24-FIX-06 behaviours (CHANGELOG.md:15) across all 532 log-related security vectors:
 (1) F-22(1) K1 smuggling: rec_b signature evaluated strictly at proven h_intro (exact_intro_height with rec_b_inclusion);
 (2) F-22(2) same-block 0x0b: a break whose inclusion_height == h_intro is ignored (strict <);
 (3) F-36/H4-01 cold-start empty peaks at seq == max_seq + 1 -> mandatory head_inclusion_proof;
 (4) F-36/H4-04 stale seq < max_seq gated on is_head (is_head=False historical verification admits);
 (5) L-8 superfluous consistency proof validated.
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sv = L.sv
VF = os.path.abspath("tools/seallink_verifier.py")
hits = collections.defaultdict(set)
cur = {"id": None}

orig_pcc = sv.Tier1Verifier._policy_compromised_cutoff


def pcc(self, nrec, issuer_pin, role, resolved_policy, chain, *, max_break_inclusion_height=None):
    if max_break_inclusion_height is not None:
        for brk in nrec.get("_compromised_breaks", []):
            ih = brk.get("inclusion_height")
            if ih is not None and int(ih) == max_break_inclusion_height:
                hits["(2) same-block break inc_h == h_intro boundary"].add(cur["id"])
            if ih is not None and int(ih) == max_break_inclusion_height - 1:
                hits["(2b) break inc_h == h_intro - 1 (convicting side)"].add(cur["id"])
    return orig_pcc(self, nrec, issuer_pin, role, resolved_policy, chain, max_break_inclusion_height=max_break_inclusion_height)


sv.Tier1Verifier._policy_compromised_cutoff = pcc

orig_vlc = sv.Tier1Verifier.verify_log_checkpoint


def vlc(self, cp_env, cp_txid, chain, **kw):
    res = orig_vlc(self, cp_env, cp_txid, chain, **kw)
    j = kw.get("journal")
    p = cp_env.get("payload", {}) if isinstance(cp_env, dict) else {}
    if j is not None and isinstance(p.get("log_id"), str):
        eh = j.log_heads.get(p["log_id"])
        if eh is not None and isinstance(p.get("seq"), int):
            if p["seq"] < eh["max_seq"] and not kw.get("is_head", True) and not kw.get("_allow_historical_below_head") and res.verdict == "ADMIT":
                hits["(4) direct is_head=False seq < max_seq ADMIT"].add(cur["id"])
            if p["seq"] < eh["max_seq"] and kw.get("is_head", True) and res.refusal_code == "CHAIN_FRAME_INVALID":
                hits["(4b) is_head=True stale seq refuse"].add(cur["id"])
            pk = eh.get("checkpoints_peaks")
            if p["seq"] == eh["max_seq"] + 1 and not (isinstance(pk, list) and len(pk) == bin(eh["max_seq"] - 1).count("1")) and (eh["max_seq"] - 1) & (eh["max_seq"] - 2) != 0:
                key = "(3) seq==max_seq+1 with untracked peaks (non-pow2): " + ("ADMIT" if res.verdict == "ADMIT" else f"REFUSE {res.refusal_code}")
                hits[key].add(cur["id"])
                if kw.get("head_inclusion_proof") is None and kw.get("head_consistency_proof") is not None:
                    hits["(3b) ...consistency-only presenter (F-36 attack shape)"].add(cur["id"])
            if p["seq"] > eh["max_seq"] and kw.get("head_consistency_proof") is not None and p["seq"] == eh["max_seq"] + 1 and isinstance(pk, list) and len(pk) == bin(eh["max_seq"] - 1).count("1"):
                hits["(5) superfluous consistency proof on tracked +1 advance"].add(cur["id"])
            if eh["max_seq"] == 1 and kw.get("head_consistency_proof") is not None:
                hits["(5b) consistency proof supplied with prev max_seq == 1"].add(cur["id"])
    return res


sv.Tier1Verifier.verify_log_checkpoint = vlc


def tracer(frame, event, arg):
    if frame.f_code.co_filename != VF:
        return None
    if event == "call" and frame.f_code.co_name == "_check_rec_sig_window":
        loc = frame.f_locals
        if loc.get("exact_intro_height") and loc.get("h_lo_incl") is None:
            hits["(1) rec_b sig at exact proven h_intro (rec_b_inclusion)"].add(cur["id"])
        elif loc.get("exact_intro_height"):
            hits["(1b) genesis seq==1 window [h_0,h_b] with exact break bound"].add(cur["id"])
        else:
            hits["(1c) omitted rec_b_inclusion window [h_a,h_b]"].add(cur["id"])
    return None


def main() -> int:
    if not os.path.exists(L.LOG_CASES):
        L.load_case("d19-mc5-sri-cross-handover-tea-admit")
    cases = json.load(open(L.LOG_CASES))
    sys.settrace(tracer)
    mism = 0
    for c in cases:
        cur["id"] = c["id"]
        if L.run(c) != (c["expected_verdict"], c["expected_refusal"]):
            mism += 1
    sys.settrace(None)
    print(f"cases: {len(cases)} mismatches: {mism}")
    keys = ["(1) rec_b sig at exact proven h_intro (rec_b_inclusion)", "(1b) genesis seq==1 window [h_0,h_b] with exact break bound",
            "(1c) omitted rec_b_inclusion window [h_a,h_b]", "(2) same-block break inc_h == h_intro boundary",
            "(2b) break inc_h == h_intro - 1 (convicting side)", "(4) direct is_head=False seq < max_seq ADMIT",
            "(4b) is_head=True stale seq refuse", "(5) superfluous consistency proof on tracked +1 advance",
            "(5b) consistency proof supplied with prev max_seq == 1"]
    keys += sorted(k for k in hits if k.startswith("(3"))
    for k in keys:
        ids = sorted(hits.get(k, ()))
        print(f"{len(ids):4d}  {k}" + (f"  e.g. {', '.join(ids[:3])}" if ids else "  <-- NO VECTOR"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

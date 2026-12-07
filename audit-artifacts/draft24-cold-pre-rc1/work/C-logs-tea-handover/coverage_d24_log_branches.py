#!/usr/bin/env python3
"""Line-coverage of draft.24-added log/TEA/handover/fraud branches in tools/seallink_verifier.py by the canonical
security-conformance vectors (all 532 log-related cases).  A branch whose refusal line is never executed has no
discriminating vector.  Line numbers are for tag v1.0.0-draft.24 (58ab5b5).
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

VF = os.path.abspath("tools/seallink_verifier.py")
PROBES = {
    10546: "warm walk: interior persisted head ABSENT -> CHAIN_FRAME_INVALID (SPEC-05:186)",
    10553: "warm walk: interior head role/terminal/issuer mismatch -> CHAIN_FRAME_INVALID",
    10459: "warm walk: immediate predecessor head mismatch -> CHAIN_FRAME_INVALID",
    10507: "warm walk: interior ancestor durable LOG_COMPROMISED",
    10634: "warm/TEA ancestor 0x0b(log_seal) freeze -> CRED_ISSUER_CLOSED",
    11359: "pre-TEA ancestor branch entered (D24-FIX-02 (ii))",
    11363: "pre-TEA ancestor seq==1 (log_id recomputed)",
    11365: "pre-TEA ancestor seq>=2 (log_id recomputation SKIPPED)",
    11491: "same-epoch historical seq == TEA.seq non-exact -> CHAIN_FRAME_INVALID",
    11600: "TEA.seq==1 direct continuation checkpoints_root check",
    11603: "TEA.seq-1 power-of-two direct continuation append check",
    11618: "TEA+1 continuation fraud -> durable LOG_COMPROMISED",
    11668: "stale rollback (is_head) -> CHAIN_FRAME_INVALID",
    11679: "same-seq equivocation vs persisted head -> LOG_COMPROMISED",
    11751: "catch-up head_inclusion_proof invalid -> CHAIN_FRAME_INVALID",
    11755: "catch-up head_consistency_proof invalid -> CHAIN_FRAME_INVALID",
    11797: "reorg_prev_checkpoint stateless auth failed -> CHAIN_FRAME_INVALID",
    11811: "reorg_prev_checkpoints_proof invalid -> CHAIN_FRAME_INVALID",
    11822: "reorg_prev state-id mismatch -> durable LOG_COMPROMISED",
    11826: "reorg_prev_consistency_proof invalid -> CHAIN_FRAME_INVALID",
    11844: "superfluous head_consistency_proof invalid -> CHAIN_FRAME_INVALID (L-8)",
    11876: "TEA+2 head_inclusion_proof missing/invalid -> CHAIN_FRAME_INVALID",
    11880: "TEA+2 head_consistency_proof invalid -> CHAIN_FRAME_INVALID",
    12881: "Mode4 raw L1_zombie: cp_prev lacks handover fields -> CHAIN_FRAME_INVALID",
    12919: "Mode4 raw L1_zombie: malformed bytes -> CHAIN_FRAME_INVALID",
    12981: "Mode4 raw L1_zombie: binding check failed -> CHAIN_FRAME_INVALID",
    12967: "Mode4 raw L1_zombie conviction path reached",
    13029: "Mode4 raw lawful successor -> CHAIN_FRAME_INVALID",
    13053: "Mode4 structured seq==1 lawful -> CHAIN_FRAME_INVALID",
    13069: "Mode4 structured: no direct link / zombie descent -> CHAIN_FRAME_INVALID",
    13092: "Mode4 structured: chain not proven -> CHAIN_FRAME_INVALID",
    13366: "historical item with no anchor target (pre-TEA) assert path",
    13319: "historical item h_cp > h_head -> proof_err",
}


def main() -> int:
    hits: dict[int, set] = {k: set() for k in PROBES}
    cur = {"id": None}

    def tracer(frame, event, arg):
        if frame.f_code.co_filename != VF:
            return None
        if event == "line" and frame.f_lineno in hits:
            hits[frame.f_lineno].add(cur["id"])
        return tracer

    if not os.path.exists(L.LOG_CASES):
        L.load_case("d19-mc5-sri-cross-handover-tea-admit")
    cases = json.load(open(L.LOG_CASES))
    sys.settrace(tracer)
    mism = 0
    for c in cases:
        cur["id"] = c["id"]
        got = L.run(c)
        if got != (c["expected_verdict"], c["expected_refusal"]):
            mism += 1
    sys.settrace(None)
    print(f"cases executed: {len(cases)}; expectation mismatches: {mism}")
    for ln, desc in PROBES.items():
        ids = sorted(hits[ln])
        print(f"L{ln:5d} {len(ids):4d} cases  {desc}" + (f"  e.g. {ids[0]}" if ids else "   <-- NO VECTOR"))
    return 0


if __name__ == "__main__":
    sys.exit(main())

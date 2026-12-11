#!/usr/bin/env python3
"""G-12 PoC (Class II) — a court 0x0c that INTERCEPTS a pending 0x13 (Phase 3) in block H, plus the State-4
owner's 0x10 cancelling that new recovery in the same block H.

* reference: Phase 3 opens pending_rec (opened_rec_at_h=True) and Phase 4b applies the same-block 0x10
  (tools/seallink_verifier.py:9322-9337 + 9420-9435) -> recovery cancelled, B_1 kept.  This follows SPEC-04:262
  ("pending_rec opens (eligible for Phase-4b same-block 0x10 on the new pending_rec)").
* spec-literal per SPEC-04:264: "Phase 4b: Process same-block 0x10 cancellations ... against transitions
  opened in Phase 4" -> an intercept is opened in Phase 3, so the 0x10 is not processed in 4b; Phase 3 of
  later heights only scans 0x10s confirmed at that later height (cf. :8072-8076), so the cancel is lost and
  the recovery matures -> the identity moves to the court's target.  Emulated by evaluating the unmodified
  reference on the chain without that (never-again-considered) 0x10.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sl = U.sl
H = U.H


def build(cancel_h: int | None) -> dict:
    c = U.case("d11-0x13-0x0c-intercept-phase3-wins-no-burn")  # T_rebind @749600, court intercept T_rec @749620
    inp = c["inputs"]
    for k in ("expect_active_name", "expect_rebind_outcome", "expect_recovery_burned"):
        inp.pop(k, None)
    ch = inp["chain"]
    cid_rec = sl.object_id(inp["origin_bundle"]["recovery_bindings"][0])
    if cancel_h is not None:
        v1 = ch["names"]["id/alice-v1"]["updates"]
        v1.append(U.mk_upd("id/alice-v1", v1[0]["owner_policy"], {}, txid=U.h32("G12-owner-0x10"), height=cancel_h,
                           prev=v1[-1], opreturn_hex=U.frame_0x10(cid_rec)))
    return U.renorm(c)


def main() -> None:
    r = H.Result("G-12")
    c_same = build(749620)
    st, err = U.origin_state(c_same)
    r.check("reference: intercept + same-block owner 0x10 -> identity", (err, st and st["binding"]["name"]), (None, "id/alice-v1"))
    r.check("reference: recovery outcome", st and st["recovery_events"][-1]["outcome"], "cancelled_restored")
    c_lit = build(None)  # SPEC-04:264-literal: same-block 0x10 on a Phase-3-opened recovery is never applied
    stl, errl = U.origin_state(c_lit)
    r.check("SPEC-04:264-literal reading -> identity (recovery matures)", (errl, stl and stl["binding"]["name"]), (None, "id/alice-rec"))
    c_next = build(749621)
    stn, errn = U.origin_state(c_next)
    r.check("control: 0x10 one block later (Phase 3 in both readings) -> identity", (errn, stn and stn["binding"]["name"]), (None, "id/alice-v1"))
    r.finish("CLASS II LOW CONFIRMED")


if __name__ == "__main__":
    main()

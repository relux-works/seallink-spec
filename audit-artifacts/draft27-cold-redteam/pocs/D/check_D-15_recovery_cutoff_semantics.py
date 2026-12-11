#!/usr/bin/env python3
"""D-15 quick check (Class III) — recovery cutoff vs burn semantics.

Hypothesis: SPEC-06:163 (10c uses `recovery_boundary_height`) and SPEC-06:217 (`use_tx_height <= boundary_height`)
name different variables; later `boundary` entries ratchet cutoffs; the "pre-fencing" burn scope is undefined, so
hosts diverge (SEAL_SPENT vs admit; INVOKE_REPLAY vs UNCERTAIN).

Spec resolution: SPEC-06:215 "Monotonic cutoff advancement (H5-04): both `recovery` and `boundary` entries advance
`recovery_boundary_height` and `recovery_boundary_header_time` strictly via max(existing, new)" — i.e. the 10c and §6(5)
bullets refer to the SAME advanced cutoff; the burn runs "On BOTH append("recovery") AND replay_persisted_entries" at the
recovery entry, i.e. over reservations that precede it.  Code: tools/seallink_verifier.py:2100-2134 (recovery/boundary
indices), 3862-3866 (single-use cutoff), 19733 (iat cutoff).
Checks: (1) spend in (H1, H2] after recovery(H1, uncleared) + boundary(H2) -> SEAL_SPENT, while recovery(H1, cleared)
alone admits the same spend; (2) an operator-appended later boundary ratchets the iat cutoff (specified max semantics);
(3) a POST-recovery unsettled reservation survives restart replay as UNCERTAIN, a PRE-recovery one is burned.
All three match the single normative rule -> Class III.  Exit 1 = defence/consistency confirmed; exit 2 = harness error.
"""
from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

sv = U.sv
R = U.Result("D-15")
FENCED_AT = 1795212000


def seeded(case_id: str, entries: list) -> dict:
    c = U.H.case(case_id)
    c["inputs"]["journal"] = {"journal_id": c["inputs"]["journal"]["journal_id"], "chain_scope": ["main", U.GENESIS_MAIN],
                              "initial_entries": entries}
    return c


try:
    rec_uncleared = {"kind": "recovery", "body": {"boundary_header_time": FENCED_AT + 7000, "boundary_height": 750002,
                                                  "fenced_at": FENCED_AT, "new_write_token": 2, "prev_write_token": 1}}
    rec_cleared = {"kind": "recovery", "body": {"boundary_header_time": 1795219990, "boundary_height": 750002,
                                                "fenced_at": FENCED_AT, "new_write_token": 2, "prev_write_token": 1}}
    bnd_h2 = {"kind": "boundary", "body": {"block_hash": U.h32("d15-b750008"), "block_height": 750008, "header_time": 1795219990}}
    su = "d19-mc2-su-recovery-boundary-eq"   # single-use 0x11 spend confirmed at 750005, invocation iat 1795220000
    R.check("(1) recovery(H1=750002, uncleared)+boundary(H2=750008): spend@750005 treated consumed",
            U.H.run(seeded(su, [rec_uncleared, bnd_h2])), ("REFUSE", "SEAL_SPENT"))
    R.check("(1) recovery(H1=750002, cleared) alone: spend@750005 > cutoff admitted",
            U.H.run(seeded(su, [rec_cleared])), ("ADMIT", None))
    j = sv.FencedJournal.from_dict({"journal_id": U.h32("d15-j"), "chain_scope": ["main", U.GENESIS_MAIN], "initial_entries": [rec_uncleared, bnd_h2]})
    R.check("(1) one advanced cutoff variable (max over recovery+boundary)", (j.recovery_boundary_height, j.recovery_boundary_header_time), (750008, 1795219990))

    # (2) a later operator-appended boundary ratchets the iat cutoff past a fresh invocation (specified max semantics)
    fx2 = U.base_inv_fx()
    base2 = U.normalize_inputs(fx2)             # invocation iat = now - 10
    iat2 = base2["invocation"]["payload"]["iat"]
    late = {"kind": "boundary", "body": {"block_hash": U.h32("d15-b750009"), "block_height": 750009, "header_time": iat2 + 5}}
    v2 = U.verifier()
    for label, entries, want in (("(2) later boundary (iat < header_time <= now) ratchets cutoff -> INVOKE_REPLAY", [rec_cleared, late], ("REFUSE", "INVOKE_REPLAY")),
                                 ("(2) control without the late boundary admits", [rec_cleared], ("ADMIT", None))):
        j2 = U.journal(v2, {"journal_id": U.h32("d15-j2-" + str(len(entries))), "chain_scope": ["main", U.GENESIS_MAIN], "initial_entries": entries})
        r2_ = U.invoke(v2, base2, j2)
        R.check(label, (r2_.verdict, r2_.refusal_code), want)

    # (3) burn scope = reservations preceding the recovery entry
    fx = U.base_inv_fx()
    base = U.normalize_inputs(fx)
    v = U.verifier()
    jr = U.journal(v, {"journal_id": U.h32("d15-j3"), "chain_scope": ["main", U.GENESIS_MAIN],
                       "initial_entries": [{"kind": "recovery", "body": {"boundary_header_time": base["chain"]["now"] - 20, "boundary_height": 750005,
                                                                         "fenced_at": base["chain"]["now"] - 20 - 7201, "new_write_token": 2, "prev_write_token": 1}}]})
    r = U.invoke(v, base, jr)
    R.check("(3) post-recovery invocation admitted (reservation left unsettled: crash in effect window)", (r.verdict, r.refusal_code), ("ADMIT", None))
    restarted = sv.FencedJournal.replay_persisted_entries(jr.journal_id, json.loads(json.dumps(jr.entries)), chain_scope=jr.chain_scope,
                                                          receipt_store={}, witness_pos=jr.pos, witness_commitment=jr.commitment)
    r2 = U.invoke(v, base, restarted)
    R.check("(3) after restart replay the POST-recovery reservation is UNCERTAIN (not burned)", (r2.verdict, r2.refusal_code), ("UNCERTAIN", None))
    c = U.H.case("d19-mc1-recovery-burns-unsettled-single-use")
    R.check("(3) PRE-recovery unsettled reservation is burned (published vector)", U.H.run(c), ("REFUSE", "INVOKE_REPLAY"))
except Exception as exc:  # noqa: BLE001
    print(f"HARNESS ERROR: {type(exc).__name__}: {exc}")
    sys.exit(2)

print("== D-15")
for ln in R.lines:
    print(ln)
if not R.ok:
    print("RESULT D-15: CHECK ERROR (assertions failed — investigate)")
    sys.exit(2)
print("RESULT D-15: CLASS III (defended) — NOT REPRODUCED")
sys.exit(1)

#!/usr/bin/env python3
"""C-07 PoC: `d24-fix02-tea-plus2-broken-prev-id-refuse` does not test what its note claims.

Note (security-conformance.json): "head_checkpoint at TEA.seq + 2 with forged prev_checkpoint_id MUST refuse
CHAIN_FRAME_INVALID."  The case supplies NO head_inclusion_proof / head_consistency_proof, which SPEC-05:158 requires
for any continuation at TEA.seq + 2.  So:
  (a) the HONEST cp4 with the same inputs also refuses CHAIN_FRAME_INVALID (refusal = missing proofs), and
  (b) the FORGED cp4 (prev_checkpoint_id flipped) WITH valid TEA+2 proofs is ADMITTED: at TEA.seq + 2 nothing binds
      prev_checkpoint_id (it names cp3, which is outside the TEA; SPEC-05:188 leaves it to Mode 4).
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sl = L.sl


def main() -> int:
    import build_draft22_suite as bd22
    base = L.load_case("d24-fix02-tea-plus2-broken-prev-id-refuse")
    inp = base["inputs"]
    log4 = bd22._mk_4cp_log("d24-f02-tea", "notary", None)  # deterministic rebuild of the builder fixture
    honest4 = log4["cps"][3]
    forged4 = inp["checkpoint"]
    same_except_prev = {k: v for k, v in honest4["payload"].items() if k != "prev_checkpoint_id"} == {k: v for k, v in forged4["payload"].items() if k != "prev_checkpoint_id"}
    print("rebuild matches vector (all payload fields but prev_checkpoint_id):", same_except_prev,
          "| forged prev_checkpoint_id != sid(cp3):", forged4["payload"]["prev_checkpoint_id"] != log4["sids"][2])
    out = {"tagged (forged, no proofs)": L.run(base)}
    tx4 = inp["checkpoint_txid"]
    # (a) honest cp4, same inputs, no proofs: rewrite cp4 tx commitment back to the honest envelope
    ca = copy.deepcopy(base)
    ca["inputs"]["checkpoint"] = honest4
    op_h = sl.encode_opreturn(0x14, sl.content_addr(honest4)).hex()
    txa = ca["inputs"]["chain"]["txs"][tx4]
    txa["outputs"]["0"]["script_pubkey_hex"] = op_h
    if "opreturn_hex" in txa:
        txa["opreturn_hex"] = op_h
    out["(a) honest cp4, no proofs"] = L.run(ca)
    # (b) forged cp4 + valid TEA+2 proofs (leaf idx TEA.seq-1 = 1 in tree 3; consistency 1 -> 3)
    cb = copy.deepcopy(base)
    cb["inputs"]["head_inclusion_proof"] = log4["inc_2_in_4"]
    cb["inputs"]["head_consistency_proof"] = log4["cons_2_to_4"]
    out["(b) forged cp4 + valid TEA+2 proofs"] = L.run(cb)
    # control: honest cp4 + valid proofs
    cc = copy.deepcopy(ca)
    cc["inputs"]["head_inclusion_proof"] = log4["inc_2_in_4"]
    cc["inputs"]["head_consistency_proof"] = log4["cons_2_to_4"]
    out["(c) honest cp4 + valid proofs"] = L.run(cc)
    for k, v in out.items():
        print(f"{k:40s} -> {v[0]} {v[1]}")
    ok = (same_except_prev and out["tagged (forged, no proofs)"] == ("REFUSE", "CHAIN_FRAME_INVALID")
          and out["(a) honest cp4, no proofs"] == ("REFUSE", "CHAIN_FRAME_INVALID")
          and out["(b) forged cp4 + valid TEA+2 proofs"] == ("ADMIT", None)
          and out["(c) honest cp4 + valid proofs"] == ("ADMIT", None))
    if ok:
        print("RESULT: CONFIRMED  the vector refuses only for missing TEA+2 proofs; a forged prev_checkpoint_id at TEA.seq+2 with valid proofs is ADMITTED")
        return 0
    print("RESULT: NOT-CONFIRMED  outcomes differ from the hypothesis")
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

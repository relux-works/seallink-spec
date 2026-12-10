#!/usr/bin/env python3
"""C-08 PoC (lead hint on `d24-fix04-mode4-perm-eol-p2a-spend-refuse`): Mode 4 precedence for a terminal cp_prev
WITHOUT handover fields is implemented only on the raw path.

SPEC-05:221 (continuation preamble, shared by the raw AND structured sub-bullets): "when cp_prev.payload.terminal ==
true, FIRST require cp_prev carries handover_next_vout and handover_next_policy (rejecting permanent-EOL P2A spends with
CHAIN_FRAME_INVALID BEFORE evaluating any L1_zombie carve-out), then verify that cp_next_tx physically spends
(cp_prev_txid, 1) (matching compile(next_log_policy) or compile(handover_next_policy)) ...".
Raw path (the vector): CHAIN_FRAME_INVALID first -> matches the text.
Structured path, same physical P2A spend, cp_next genuinely signed by the issuer: the reference never checks the
handover fields, runs _auth_cp(cp_next) first and refuses CHAIN_TX_CONSTRUCTION (the P2A input cannot satisfy
Witness Profile W).  A text-following implementation returns CHAIN_FRAME_INVALID.  No vector covers the structured
sibling.
Run from repo root: venv python -P -s <this file>"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sl = L.sl


def main() -> int:
    import build_draft11_suite as bd11
    base = L.load_case("d24-fix04-mode4-perm-eol-p2a-spend-refuse")
    f = base["inputs"]["fraud"]
    eco = bd11._build_log_ecosystem("d24-m4-eol", role="notary", with_4_checkpoints=False)
    cpp = f["cp_prev"]["payload"]
    assert cpp["issuer"]["role_policy"]["pks"] == [eco["iss_role"]["xonly"]], "rebuilt key mismatch"
    # genuinely signed post-EOL continuation (structured), committed by the same P2A-spending zombie tx
    p2 = copy.deepcopy(cpp)
    p2.update({"seq": 2, "terminal": False, "prev_log_outpoint": {"txid": f["cp_prev_txid"], "vout": 1},
               "prev_checkpoint_id": sl.checkpoint_state_id(cpp),
               "checkpoints_root": sl.ckpt_leaf(1, sl.checkpoint_state_id(cpp)).hex(),
               "next_log_policy": copy.deepcopy(eco["seal_pol"]) if "seal_pol" in eco else {"kind": "key", "pk": L._kp("c24-x")["comp"]},
               "next_log_vout": 1})
    cp_next = sl.sign_envelope(p2, [eco["iss_role"]["sk"]])
    cs = copy.deepcopy(base)
    fs = cs["inputs"]["fraud"]
    fs.pop("cp_next_raw_hex")
    fs["cp_next"] = cp_next
    ztx = cs["inputs"]["chain"]["txs"][fs["cp_next_txid"]]
    op = sl.encode_opreturn(0x14, sl.content_addr(cp_next)).hex()
    ztx["outputs"]["0"]["script_pubkey_hex"] = op
    if "opreturn_hex" in ztx:
        ztx["opreturn_hex"] = op
    r_raw = L.run(base)
    r_struct = L.run(cs)
    print("raw path (canonical vector)        ->", r_raw)
    print("structured sibling (same P2A spend) ->", r_struct)
    if r_raw == ("REFUSE", "CHAIN_FRAME_INVALID") and r_struct == ("REFUSE", "CHAIN_TX_CONSTRUCTION"):
        print("RESULT: CONFIRMED  structured Mode 4 skips SPEC-05:221's handover-field-first rule (CHAIN_TX_CONSTRUCTION vs text CHAIN_FRAME_INVALID)")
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

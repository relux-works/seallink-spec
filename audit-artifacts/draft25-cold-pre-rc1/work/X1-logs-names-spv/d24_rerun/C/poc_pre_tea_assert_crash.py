#!/usr/bin/env python3
"""C-05 PoC: uncaught AssertionError in the D24-FIX-02 pre-TEA path, reachable with public data only.

_verify_log_tracked_item computes is_pre_tea_item from the ITEM's declared log_id, but verify_log_checkpoint then
asserts `log_id in valid_pred_lids` on the CHECKPOINT's payload log_id (seallink_verifier.py, branch
`elif _allow_pre_tea_ancestor: assert log_id in valid_pred_lids`).  Presenting a genuine public notary act of the
pinned lineage (log_id = pre-TEA ancestor L1) together with ANY genuine on-chain successor-epoch checkpoint of a
foreign log (any issuer) as LogCtx.checkpoint raises AssertionError instead of refusing CHAIN_FRAME_INVALID.
With `python -O` the assert disappears and the call refuses (CHAIN_FRAME_INVALID).
Run from repo root: venv python -P -s <this file>
"""
from __future__ import annotations

import copy
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sl = L.sl


def build() -> dict:
    holder: dict = {}

    def items(ei, s, lid, pin, sk, ch):
        if ei == 1 and s == 2:
            env = L.mk_notary_act(lid, pin, sk, "c24-crash-genuine", ch)
            holder["genuine"] = env
            return [env]
        return []

    lin = L.build_lineage("c24-crash-a", [1, 3, 1, 2], items=items)
    other = L.build_lineage("c24-crash-b", [1, 1], start_h=749600)  # foreign issuer, foreign lineage L0' -> L1'
    ch = copy.deepcopy(lin["chain"])
    for k in ("txs", "names", "blocks"):
        for kk, vv in other["chain"][k].items():
            ch[k].setdefault(kk, vv)
    e1, e3 = lin["epochs"][1], lin["epochs"][3]
    tea = L.tea_for(lin, 3, 0)
    g = holder["genuine"]
    _, _, gpf = e1["items"][sl.object_id(g["payload"])]
    foreign = other["epochs"][1]  # genuine successor-epoch checkpoint (has predecessor_log_id) of an unrelated log
    lctx = {
        "batch_proof": gpf, "checkpoint": foreign["cps"][0], "checkpoint_txid": foreign["txs"][0],
        "head_checkpoint": e3["cps"][1], "head_checkpoint_txid": e3["txs"][1],
        "smt_proof": sl.smt_prove({}, f"act:{sl.object_id(g['payload'])}|*"),
    }
    return L.mk_case("c24-crash", "notary_act", {"chain": ch, "notary": g, "log_ctx": lctx, "trusted_epoch_anchor": tea})


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--child":
        case = build()
        try:
            print("CHILD", L.bss.execute_security_case(case))
        except AssertionError as e:
            print("CHILD AssertionError", repr(e))
        return 0
    case = build()
    res_normal = L.run(case)
    print("python (asserts on)  ->", res_normal)
    r = subprocess.run([sys.executable, "-O", "-P", "-s", os.path.abspath(__file__), "--child"], capture_output=True, text=True, cwd=L.REPO)
    line = [x for x in r.stdout.splitlines() if x.startswith("CHILD")]
    print("python -O (stripped) ->", line[-1] if line else r.stdout + r.stderr)
    if res_normal[0] == "EXCEPTION" and line and "REFUSE" in line[-1]:
        print("RESULT: CONFIRMED  public inputs raise AssertionError in verify_log_checkpoint's pre-TEA branch (refuses only under -O)")
        return 0
    print("RESULT: NOT-CONFIRMED  no assertion crash observed")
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

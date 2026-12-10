#!/usr/bin/env python3
"""X1-04 PoC: the two FORK #3 vectors do not discriminate the semantics they are named for.
  S1:1137 d25-fix10-fork3-overcap-b1-forfeits-0x10-veto-0x0c-promotes-admit: B_1 carries NO 0x10 frame, so there is no veto
          to forfeit; the row admits identically with the cap removed (max_history_steps 16384).
  S1:1136 d25-fix10-fork3-overcap-b2-renders-0x13-inert-0x0c-promotes-admit: asserts only expect_active_name; the 0x13
          outcome is `rejected` (inert) under the vector's cap but `intercepted_by_0x0c` without it -- same active name.
Also checks S2:1001's shadow checkpoint seq (the FORK #1 fix concerns seq >= 2).
Usage: python -P -s poc_fork3_vectors_nondiscriminating.py [checkout]
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x1lib as X  # noqa: E402


def main() -> int:
    X.init(sys.argv[1] if len(sys.argv) > 1 else None)
    ok = True
    for cid, b1 in (("d25-fix10-fork3-overcap-b1-forfeits-0x10-veto-0x0c-promotes-admit", "id/alice-v1"),
                    ("d25-fix10-fork3-overcap-b2-renders-0x13-inert-0x0c-promotes-admit", "id/alice-v1")):
        c = X.get(cid)
        ups = c["inputs"]["chain"]["names"][b1]["updates"]
        n10 = sum(1 for u in ups if (u.get("opreturn_hex") or "").startswith("6a05534c4e4b10"))
        asserts = sorted(k for k in c["inputs"] if k.startswith("expect_"))
        res = {}
        for cap in (c["inputs"].get("max_history_steps"), 16384):
            cc = copy.deepcopy(c)
            cc["inputs"]["max_history_steps"] = cap
            res[cap] = X.origin_probe(cc)
            res[cap]["row"] = X.run(cc)
        print(f"{X.anchor(c)} {cid}\n   B_1 0x10 frames: {n10}; row assertions: {asserts}")
        for cap, r in res.items():
            print(f"   max_history_steps={cap:<5} -> row {r['row']} | active={r['active']} rebind={r['rebind']} recovery={r['recovery']}")
        caps = list(res)
        same_row = res[caps[0]]["row"] == res[caps[1]]["row"]
        ok = ok and same_row
    c = X.get("d25-fix04-fork1-pre-tea-shadow-0x14-forgery-refuse")
        # the item checkpoint is inputs.log_ctx.checkpoint for credential runners
    lc = None
    for k, v in c["inputs"].items():
        if isinstance(v, dict) and "log_ctx" in v:
            lc = v["log_ctx"]
    lc = lc or c["inputs"].get("log_ctx")
    if isinstance(lc, dict):
        cp = lc.get("checkpoint", {}).get("payload", {})
        print(f"{X.anchor(c)} shadow item checkpoint: seq={cp.get('seq')} log_id={str(cp.get('log_id'))[:12]} "
              f"predecessor_log_id={'yes' if cp.get('predecessor_log_id') else 'no'} pred_dr_in_payload={'predecessor_terminal_denials_root' in cp}")
    else:
        print(f"{X.anchor(c)} inputs keys: {list(c['inputs'])}")
    if ok:
        print("RESULT: CONFIRMED both FORK #3 vectors produce the identical canonical row with the cap removed (no 0x10 to forfeit; 0x13 outcome not asserted)")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)

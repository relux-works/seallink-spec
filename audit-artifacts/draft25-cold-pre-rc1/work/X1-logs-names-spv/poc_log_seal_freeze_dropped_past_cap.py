#!/usr/bin/env python3
"""X1 PoC: an owner-authored 0x0b(role="log_seal") freeze that is the issuer name's (max_name_history_entries+1)-th
confirmed update is SILENTLY IGNORED by `_scan_confirmed_0x0b_breaks` (D25-FIX-11 / F-09B): when called with
at_height (= log_root_height, always set on log paths) it scans only `updates[:min(len, max_history_steps)]` and the
tail loop checks prev_input chaining only, never 0x0b frames.  A checkpoint forged with a stolen link.<role> key at
h_cp in [h_c, h_0x0b) is ADMITted although the owner froze the log.

Text: SPEC-05:176 "any 0x14 checkpoint in the frozen log ... at h_cp >= h_c refuses CRED_ISSUER_CLOSED"; SPEC-02:153/:330
count the 16,384 cap over updates with confirmed_height <= at_height (here at most the entries up to h_cp, within the cap)
and stop early ONLY at a custody break -- no custody break exists here.  A text-literal implementation sees the freeze
(REFUSE CRED_ISSUER_CLOSED) or, applying the cap to the whole lineage, fails closed NAME_HISTORY_UNAVAILABLE; the
reference ADMITs.  Role-compromise 0x0b on credentials (resolve_name) scans the full list and is NOT affected (control).

Cap simulated with the harness override `max_history_steps` (SPEC-02:38, RUNNERS.md:42): cap = index of the 0x0b
update, so issuer verification at h_cp (entries <= h_cp == cap) is still within the bound.
Usage: python -P -s poc_log_seal_freeze_dropped_past_cap.py [checkout]
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x1lib as X  # noqa: E402

CASES = [
    "d19-dec1d-0x0b-log-seal-post-hc-refuse-closed",          # cold log_checkpoint, h_c == h_cp < h_0x0b
    "d24-fix07-post-break-log-0x0b-freezes-refuse",           # post-custody-break log, D24-FIX-07
    "d25-w05c-tea-post-break-log-0x0b-freezes-refuse",        # TEA-pinned path
    "d20-fix11-0x0b-log-seal-survives-name-expired-refuse",   # log_fraud path (_auth_cp)
    "d21-fix04-multihop-tea-l0-0x0b-log-seal-freezes-l2-refuse",
]


def main() -> int:
    X.init(sys.argv[1] if len(sys.argv) > 1 else None)
    hits = 0
    for cid in CASES:
        c = X.get(cid)
        ch = c["inputs"]["chain"]
        iss = None
        for n, v in ch["names"].items():
            idx = [i for i, u in enumerate(v["updates"]) if (u.get("opreturn_hex") or "").startswith("6a05534c4e4b0b")]
            if idx:
                iss, k = n, idx[0]
                h0b = v["updates"][k]["confirmed_height"]
        cp_tx = c["inputs"].get("checkpoint_txid")
        h_cp = ch["txs"].get(cp_tx, {}).get("confirmed_height") if cp_tx else None
        n_le_cp = sum(1 for u in ch["names"][iss]["updates"] if h_cp is not None and u["confirmed_height"] <= h_cp)
        base = X.run(c)
        cc = copy.deepcopy(c)
        cc["inputs"]["max_history_steps"] = k  # 0x0b becomes entry #cap+1
        mut = X.run(cc)
        cc2 = copy.deepcopy(c)
        cc2["inputs"]["max_history_steps"] = k + 1  # control: 0x0b is exactly entry #cap
        ctl = X.run(cc2)
        print(f"{X.anchor(c):8s} {cid}\n    issuer {iss}: 0x0b is update #{k + 1} @h={h0b}; h_cp={h_cp} (issuer entries <= h_cp: {n_le_cp})"
              f"\n    published -> {base} | cap={k + 1} (0x0b = entry #cap) -> {ctl} | cap={k} (0x0b = entry #cap+1) -> {mut}")
        if base == ("REFUSE", "CRED_ISSUER_CLOSED") and ctl == base and mut == ("ADMIT", None):
            hits += 1
    # control: role-compromise 0x0b in resolve_name is scanned over the full list (no silent drop)
    v = X.sv.Tier1Verifier(pinned_network="main", pinned_genesis=X.rm.GENESIS_MAIN, max_history_steps=2)
    c = X.get(CASES[0])
    chv = X.sv.ChainView(c["inputs"]["chain"])
    rec, err = v.resolve_name("id/d19-s1-op", chv, at_height=749990)
    nb = len((rec or {}).get("_compromised_breaks", [])) if rec else None
    print(f"control resolve_name('id/d19-s1-op', at_height=749990, cap=2): err={err} compromise breaks seen={nb} (0x0b at entry #3 is NOT dropped)")
    if hits >= 3:
        print(f"RESULT: CONFIRMED {hits}/{len(CASES)} frozen-log vectors flip REFUSE CRED_ISSUER_CLOSED -> ADMIT when the owner's "
              "0x0b(log_seal) is the issuer's 16,385th update (scan truncates at the index cap, no custody break, no fail-closed)")
        return 0
    print("RESULT: NOT-CONFIRMED freeze survives the cap")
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

#!/usr/bin/env python3
"""X1-02 companion PoC WITHOUT the max_history_steps harness override (RUNNERS.md:42 lists the override only for
name_resolve / origin_status / tier2_name_history, not log_checkpoint): a real 16,386-entry issuer name history.

Base: S2:540 d19-dec1d-0x0b-log-seal-post-hc-refuse-closed (owner 0x0b(log_seal, h_c=749990) confirmed @749996;
checkpoint seq 2 confirmed @h_cp=749990).  The issuer's FIRSTUPDATE is moved to 732000, N routine owner-authored NAME_UPDATEs are
inserted one per block (732001..) and the original UPDATE moved to 748500, all before h_cp, keeping prev_input chaining,
value and owner script unchanged (a busy but honest issuer); the 0x0b update still spends the same name input, so its
commitment is unchanged.  Default verifier cap 16,384.
  N = 16,381 -> the 0x0b is entry #16,384  -> expected REFUSE CRED_ISSUER_CLOSED (control)
  N = 16,382 -> the 0x0b is entry #16,385  -> reference ADMITs (freeze silently dropped); issuer entries <= h_cp = 16,384
Usage: python -P -s poc_log_seal_freeze_dropped_real16k.py [checkout]
"""
from __future__ import annotations

import copy
import hashlib
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x1lib as X  # noqa: E402

CID = "d19-dec1d-0x0b-log-seal-post-hc-refuse-closed"
ISS = "id/d19-s1-op"


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def move(ch: dict, u: dict, h: int, tag: str) -> None:
    bh = h32(f"x1-16k-move-{tag}-{h}")
    ch["blocks"][bh] = h
    old_bh = u.get("block_hash")
    u["block_hash"], u["confirmed_height"] = bh, h
    tx = ch["txs"].get(u["txid"])
    if isinstance(tx, dict):
        tx["block_hash"], tx["confirmed_height"] = bh, h
    # keep any other tx in the same old block untouched
    _ = old_bh


def build(n_insert: int) -> dict:
    c = X.get(CID)
    ch = c["inputs"]["chain"]
    ups = ch["names"][ISS]["updates"]
    fu, u1, u0b = ups
    move(ch, fu, 732000, "fu")
    ins = []
    prev = fu
    for i in range(n_insert):
        h = 732001 + i
        bh = h32(f"x1-16k-blk-{h}")
        ch["blocks"][bh] = h
        u = {"block_hash": bh, "block_time": 1795000000 + i, "confirmed_height": h, "op": "NAME_UPDATE",
             "output_script_hex": u1["output_script_hex"], "owner_policy": copy.deepcopy(u1["owner_policy"]),
             "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"],
                            "witness_policy": copy.deepcopy(u1["owner_policy"])},
             "txid": h32(f"x1-16k-tx-{i}"), "vout": 0}
        ins.append(u)
        prev = u
    assert prev["confirmed_height"] < 748500
    move(ch, u1, 748500, "u1")
    # u1 now spends the last inserted update; u0b (the 0x0b) still spends u1, so its commitment (name_input) is unchanged
    u1["prev_input"] = {**u1["prev_input"], "txid": prev["txid"], "vout": prev["vout"]}
    ch["names"][ISS]["updates"] = [fu] + ins + [u1, u0b]
    c["inputs"].pop("max_history_steps", None)
    return c


def main() -> int:
    X.init(sys.argv[1] if len(sys.argv) > 1 else None)
    base = X.get(CID)
    print(f"{X.anchor(base)} {CID}: published -> {X.run(base)} (expected {base['expected_verdict']} {base.get('expected_refusal')})")
    out = {}
    for n in (16381, 16382):
        c = build(n)
        ups = c["inputs"]["chain"]["names"][ISS]["updates"]
        k = len(ups)
        le_cp = sum(1 for u in ups if u["confirmed_height"] <= 749990)
        t = time.time()
        out[n] = X.run(c)
        print(f"  inserted {n}: issuer entries={k} (0x0b = entry #{k}), entries <= h_cp(749990) = {le_cp}, default cap 16384 "
              f"-> {out[n]}  [{time.time() - t:.1f}s]")
    if out[16381] == ("REFUSE", "CRED_ISSUER_CLOSED") and out[16382] == ("ADMIT", None):
        print("RESULT: CONFIRMED with a real 16,385-entry issuer history and the default cap, the owner's 0x0b(log_seal) freeze is "
              "dropped and the frozen checkpoint ADMITs (entry #16,384 control refuses CRED_ISSUER_CLOSED)")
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

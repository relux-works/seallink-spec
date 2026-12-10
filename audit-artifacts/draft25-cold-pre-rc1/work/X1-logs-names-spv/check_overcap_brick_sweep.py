#!/usr/bin/env python3
"""X1 check (d): is the 16,384 history-cap -> 0x0c brick (draft.24 F-03 / BLK-6) really closed?

For every origin_status vector whose baseline automaton PROMOTES a 0x0c recovery (recovery outcome 'promoted'), pad the
pre-recovery active binding B_k (the name the hot-key thief controls) with routine owner-authored NAME_UPDATEs placed
(a) before h_rec, (b) inside [h_rec, h_rec+D), (c) after maturity, until B_k is one entry over a cap chosen so that EVERY
other lineage (issuer, recovery target, guardians, b2) stays within it.  Anti-bricking (SPEC-04:213, :247, :258) requires the
recovery still to promote.  Any REFUSE ORIGIN_STATUS_INCOMPLETE / NAME_HISTORY_UNAVAILABLE is a residual brick.
Usage: python -P -s check_overcap_brick_sweep.py [checkout]
"""
from __future__ import annotations

import copy
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import x1lib as X  # noqa: E402


def h32(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def rec_info(c: dict):
    ch = c["inputs"]["chain"]
    out = []
    for tid, tx in ch["txs"].items():
        for o in (tx.get("outputs") or {}).values():
            if (o.get("script_pubkey_hex") or "").startswith("6a05534c4e4b0c"):
                out.append((tx.get("confirmed_height"), tid))
    return sorted(x for x in out if x[0] is not None)


def pad(c: dict, name: str, start_h: int, n: int) -> bool:
    ch = c["inputs"]["chain"]
    ups = ch["names"][name]["updates"]
    prev = ups[-1]
    if prev.get("confirmed_height") is None or start_h <= prev["confirmed_height"]:
        return False
    for i in range(n):
        h = start_h + i
        bh = h32(f"x1sweep-{name}-{h}")
        ch["blocks"][bh] = h
        txid = h32(f"x1sweep-tx-{name}-{h}")
        u = {"block_hash": bh, "block_time": (prev.get("block_time") or 1795210000) + 60 * (i + 1), "confirmed_height": h,
             "op": "NAME_UPDATE", "output_script_hex": prev["output_script_hex"], "owner_policy": copy.deepcopy(prev["owner_policy"]),
             "prev_input": {"sighash_bytes": [1], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": copy.deepcopy(prev["owner_policy"])},
             "txid": txid, "vout": 0}
        if prev.get("op") == "NAME_UPDATE" and isinstance(prev.get("prev_input"), dict) and "witness_policy" in prev["prev_input"]:
            u["prev_input"]["witness_policy"] = copy.deepcopy(prev["owner_policy"])
        ups.append(u)
        prev = u
    return True


def main() -> int:
    X.init(sys.argv[1] if len(sys.argv) > 1 else None)
    cands = []
    for c in X.load_cases(lambda c: c["runner"] == "origin_status" and c["expected_verdict"].startswith("ADMIT")):
        r = X.origin_probe(c)
        if r["recovery"] == "promoted" and rec_info(c):
            cands.append((c, r))
    print(f"baseline vectors whose automaton promotes a 0x0c recovery: {len(cands)}")
    bricks = []
    tested = 0
    for c, r0 in cands:
        ch = c["inputs"]["chain"]
        prom_name = r0["active"]
        b1 = (c["inputs"]["origin_bundle"].get("name_binding") or {}).get("name")
        if b1 not in ch["names"] or b1 == prom_name:
            continue
        rec_txs = rec_info(c)
        tip = ch["tip_height"]
        d = int(c["inputs"]["origin_bundle"]["origin"]["payload"]["name_recovery"]["delay_blocks"])
        last_rec_h = rec_txs[-1][0]
        others = max(len([u for u in v["updates"] if u.get("confirmed_height") is not None]) for n, v in ch["names"].items() if n != b1)
        cap = max(others, len(ch["names"][b1]["updates"]), 2)
        n_b1 = len(ch["names"][b1]["updates"])
        need = cap - n_b1 + 1
        last_b1_h = ch["names"][b1]["updates"][-1]["confirmed_height"]
        positions = {"pre_rec": last_rec_h - need - 1, "in_window": last_rec_h + 1, "post_maturity": last_rec_h + d + 1}
        for pos, sh in positions.items():
            cc = copy.deepcopy(c)
            if sh <= last_b1_h or sh + need > tip:
                continue
            if not pad(cc, b1, sh, need):
                continue
            cc["inputs"]["max_history_steps"] = cap
            r = X.origin_probe(cc)
            tested += 1
            flag = "" if (r["active"] == prom_name and r["verdict"].startswith("ADMIT")) else "  <== NOT PROMOTED"
            print(f"  {X.anchor(c):8s} {c['id'][:62]:62s} pad {b1} x{need} @{pos:13s} cap={cap:3d} -> {r['verdict']} {r['refusal']} active={r['active']} rec={r['recovery']}{flag}")
            if flag:
                bricks.append((c["id"], pos, r))
    print(f"tested {tested} padded variants; residual bricks: {len(bricks)}")
    for b in bricks:
        print("  BRICK", b)
    if bricks:
        print(f"RESULT: CONFIRMED {len(bricks)} padded-B_k variants still block a valid 0x0c recovery")
        return 0
    print("RESULT: NOT-CONFIRMED no residual over-cap brick of 0x0c recovery found (B_k padded pre/in/post window)")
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

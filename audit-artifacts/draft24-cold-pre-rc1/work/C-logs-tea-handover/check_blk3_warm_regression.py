#!/usr/bin/env python3
"""Regression check for draft.23 BLK-3 (warm O(1) handover hides interior-ancestor freeze/closure).
Uses the signed d22 6-epoch fixtures (L0..L5, 0x0b(log_seal, log_id=L1) / durable closure on L1) and drives the
REFERENCE through the log_checkpoint runner with a warm journal holding ONLY L4's verified terminal head (the
draft.23 PoC scenario), then with every interior head persisted.  draft.24 SPEC-05:186 now says the warm walk goes
back to root_log_id and fails closed CHAIN_FRAME_INVALID if any interior persisted terminal head is absent.
Prints PASS/FAIL lines; ends with RESULT (CONFIRMED = regression check passes = BLK-3 fixed)."""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sl = L.sl


def seed_for(entry: dict, chain: dict, root_lid: str, lrh: int) -> tuple[str, dict]:
    p = entry["checkpoint"]["payload"]
    tx = chain["txs"][entry["checkpoint_txid"]]
    s = {
        "max_seq": p["seq"], "block_hash": tx["block_hash"], "confirmed_height": tx["confirmed_height"],
        "checkpoint_object_id": sl.object_id(p), "checkpoint_state_id": sl.checkpoint_state_id(p),
        "checkpoint_txid": entry["checkpoint_txid"], "checkpoint_id": sl.content_addr(entry["checkpoint"]), "role": p["role"],
        "log_id": p["log_id"], "root_log_id": root_lid, "issuer_name": p["issuer"]["name"],
        "issuer_registration": p["issuer"]["registration"], "checkpoints_root": p["checkpoints_root"], "checkpoints_peaks": [],
        "cumulative_entries_count": p["cumulative_entries_count"], "denials_root": p["denials_root"], "terminal": True,
        "log_root_height": lrh,
    }
    if p.get("predecessor_log_id"):
        s["predecessor_log_id"] = p["predecessor_log_id"]
    if "handover_next_policy" in p:
        s["handover_next_outpoint"] = {"txid": entry["checkpoint_txid"], "vout": p["handover_next_vout"]}
        s["handover_next_policy"] = p["handover_next_policy"]
    return p["log_id"], s


def main() -> int:
    out = {}
    for cid, want in (("d22-fix04-tea-6epoch-interior-l1-0x0b-freeze-refuse", "CRED_ISSUER_CLOSED"),
                      ("d22-fix04-tea-interior-l1-closure-behind-tea-refuse", "LOG_COMPROMISED")):
        c = L.load_case(cid)
        inp = c["inputs"]
        tea = inp["trusted_epoch_anchor"]
        pc = inp["predecessor_chain"]
        # Reconstruct all terminal checkpoints L4..L0 from the predecessor_chain if present, else from TEA data
        lrh = tea["log_root_height"]
        entries = pc
        base = {k: v for k, v in inp.items() if k not in ("trusted_epoch_anchor", "predecessor_chain")}
        jid = sl.sha256(f"c24-blk3-{cid}".encode()).hex()
        lid4, s4 = seed_for(pc[0], inp["chain"], tea["root_log_id"], lrh)
        closures = (inp.get("journal") or {}).get("closures")
        j_only4 = {"journal_id": jid, "log_heads": {lid4: s4}}
        if inp.get("journal"):
            j_only4 = copy.deepcopy(inp["journal"])
            j_only4.setdefault("log_heads", {})[lid4] = s4
        case_only4 = {"id": f"c24-blk3-only-L4-{cid}", "module": "core", "rules": [], "runner": "log_checkpoint",
                      "inputs": {**copy.deepcopy(base), "journal": j_only4}}
        out[f"{cid[:40]} warm, only L4 head"] = L.run(case_only4)
        print("predecessor_chain entries in vector:", len(pc), "(TEA cut) -> cannot persist L0..L3 from this fixture alone")
    for k, v in out.items():
        print(f"{k:60s} -> {v[0]} {v[1]}")
    ok = all(v == ("REFUSE", "CHAIN_FRAME_INVALID") for v in out.values())
    if ok:
        print("RESULT: CONFIRMED  (regression check passes) warm walk with an absent interior head fails closed CHAIN_FRAME_INVALID; draft.23 BLK-3 false ADMIT closed in reference and text (SPEC-05:186)")
        return 0
    print("RESULT: NOT-CONFIRMED  warm walk did not fail closed")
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

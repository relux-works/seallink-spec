#!/usr/bin/env python3
"""C-02 PoC (lead request): the three canonical rows disputed by the draft.24 Go/Rust clean-room peers.

Row 2524 d19-mc5-fraud-target-sid-journal-head-admit  (canonical ADMIT; Go+Rust REFUSE CHAIN_FRAME_INVALID)
Row 2477 d19-mc5-sri-cross-handover-tea-admit         (canonical ADMIT; Go REFUSE CHAIN_FRAME_INVALID, Rust ADMIT)
Row 2516 d19-mc5-fraud-authcp-exf-eq-seq-admit        (canonical ADMIT; Rust REFUSE LOG_COMPROMISED, Go ADMIT)

For each row: run the tagged input, the peers' single-field correction, and probes that isolate the UNSTATED rule
the reference relies on to ADMIT.
Run from repo root: venv python -P -s <this file>
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import c24lib as L  # noqa: E402

sl = L.sl


def main() -> int:
    res: dict[str, tuple] = {}
    # ---------------- Row 2524 ----------------
    c1 = L.load_case("d19-mc5-fraud-target-sid-journal-head-admit")
    ents = c1["inputs"]["journal"]["initial_entries"]
    b0, b1 = ents[0]["body"], ents[1]["body"]
    print(f"[2524] L0 head: log_root_height={b0['log_root_height']} confirmed_height={b0['confirmed_height']} (root seq-1)")
    print(f"[2524] L1 head: log_root_height={b1['log_root_height']} confirmed_height={b1['confirmed_height']} pred={b1['predecessor_log_id'][:8]} root={b1['root_log_id'][:8]}")
    res["2524 tagged"] = L.run(c1)
    c1f = copy.deepcopy(c1)
    c1f["inputs"]["journal"]["initial_entries"][1]["body"]["log_root_height"] = b0["log_root_height"]
    res["2524 peer fix (L1.lrh=749200)"] = L.run(c1f)
    c1g = copy.deepcopy(c1)
    c1g["inputs"]["journal"]["initial_entries"][1]["body"]["log_root_height"] = 1
    c1g["inputs"]["journal"]["initial_entries"][0]["body"]["log_root_height"] = 9_000_000
    res["2524 probe (L1.lrh=1, L0.lrh=9e6)"] = L.run(c1g)
    # what root height does the reference's warm walk actually propagate?
    v = L.sv.Tier1Verifier(pinned_network="main", pinned_genesis=L.GENESIS_MAIN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    f = c1["inputs"]["fraud"]
    ch = L.sv.ChainView(c1["inputs"]["chain"])
    j = L.sv.FencedJournal.from_dict(copy.deepcopy(c1["inputs"]["journal"]), default_chain_scope=("main", L.GENESIS_MAIN))
    ok, vr, data = v._authenticate_predecessor_chain(
        f["predecessor_log_id"], f["genesis_seal_outpoint"], "notary", f["cp_b"]["payload"]["issuer"], ch, journal=j)
    print(f"[2524] reference warm walk -> ok={ok} log_root_height={data.get('log_root_height')} (root-most persisted head's value wins; never compared)")

    # ---------------- Row 2477 ----------------
    c2 = L.load_case("d19-mc5-sri-cross-handover-tea-admit")
    tea = c2["inputs"]["trusted_epoch_anchor"]
    tea_h = c2["inputs"]["chain"]["txs"][tea["checkpoint_txid"]]["confirmed_height"]
    print(f"[2477] TEA: log_id==root_log_id={tea['log_id'] == tea['root_log_id']} seq={tea['seq']} log_root_height={tea['log_root_height']} but its own (root seq-1) tx height={tea_h}")
    res["2477 tagged"] = L.run(c2)
    c2f = copy.deepcopy(c2)
    c2f["inputs"]["trusted_epoch_anchor"]["log_root_height"] = tea_h
    res["2477 peer fix (TEA.lrh=749200)"] = L.run(c2f)
    c2g = copy.deepcopy(c2)
    c2g["inputs"]["trusted_epoch_anchor"]["log_root_height"] = 1
    res["2477 probe (TEA.lrh=1)"] = L.run(c2g)

    # ---------------- Row 2516 ----------------
    c3 = L.load_case("d19-mc5-fraud-authcp-exf-eq-seq-admit")
    f3 = c3["inputs"]["fraud"]
    lid = f3["log_id"]
    lh = c3["inputs"]["journal"]["log_heads"][lid]
    cpp = f3["cp_prev"]
    print(f"[2516] persisted head: max_seq={lh['max_seq']} checkpoint_state_id={lh['checkpoint_state_id'][:8]} txid={lh['checkpoint_txid'][:8]} h={lh['confirmed_height']}")
    print(f"[2516] fraud.cp_prev : seq={cpp['payload']['seq']} state_id={sl.checkpoint_state_id(cpp['payload'])[:8]} txid={f3['cp_prev_txid'][:8]} (prev_checkpoint_id={cpp['payload']['prev_checkpoint_id'][:8]} == seed sid)")
    res["2516 tagged"] = L.run(c3)
    c3f = copy.deepcopy(c3)
    lhf = c3f["inputs"]["journal"]["log_heads"][lid]
    txp = c3["inputs"]["chain"]["txs"][f3["cp_prev_txid"]]
    lhf.update({
        "checkpoint_id": sl.content_addr(cpp), "checkpoint_object_id": sl.object_id(cpp["payload"]),
        "checkpoint_state_id": sl.checkpoint_state_id(cpp["payload"]), "checkpoint_txid": f3["cp_prev_txid"],
        "next_log_outpoint": {"txid": f3["cp_prev_txid"], "vout": 1}, "confirmed_height": txp["confirmed_height"],
        "block_hash": txp["block_hash"],
    })
    res["2516 peer fix (seed = real seq-2)"] = L.run(c3f)
    # probe: the SAME (journal seed, cp_prev) pair through verify_log_checkpoint(is_head=False)
    c3p = {"id": "c24-2516-probe", "module": "core", "rules": ["SL-CONT-012"], "runner": "log_checkpoint",
           "inputs": {"chain": copy.deepcopy(c3["inputs"]["chain"]), "checkpoint": cpp, "checkpoint_txid": f3["cp_prev_txid"],
                      "journal": copy.deepcopy(c3["inputs"]["journal"]), "is_head": False}}
    res["2516 probe log_checkpoint(cp_prev,is_head=False)"] = L.run(c3p)

    for k, vv in res.items():
        print(f"{k:52s} -> {vv[0]} {vv[1]}")
    confirmed = (
        res["2524 tagged"] == ("ADMIT", None) and res["2524 peer fix (L1.lrh=749200)"] == ("ADMIT", None)
        and res["2524 probe (L1.lrh=1, L0.lrh=9e6)"] == ("ADMIT", None)
        and res["2477 tagged"] == ("ADMIT", None) and res["2477 peer fix (TEA.lrh=749200)"] == ("ADMIT", None)
        and res["2477 probe (TEA.lrh=1)"] == ("ADMIT", None)
        and res["2516 tagged"] == ("ADMIT", None) and res["2516 peer fix (seed = real seq-2)"] == ("ADMIT", None)
        and res["2516 probe log_checkpoint(cp_prev,is_head=False)"] == ("REFUSE", "LOG_COMPROMISED")
    )
    if confirmed:
        print("RESULT: CONFIRMED  reference ADMITs only via unstated rules: no cross-check of persisted/TEA log_root_height, and no journal same-seq equivocation check inside verify_log_fraud (its own checkpoint path refuses LOG_COMPROMISED)")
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

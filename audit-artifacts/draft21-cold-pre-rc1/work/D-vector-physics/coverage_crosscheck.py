#!/usr/bin/env python3
"""Slice D -- cross-check: every REFUSE-scope ChainView with a hard unmineability defect ('e') is either (a) a by-design
negative (BY_DESIGN list, physical_checker.py) or (b) covered by a verdict-preserving physical repair in
load_bearing_results.json or by one of the targeted repairs re-run here (incidental ordering / mempool-parent /
txid-height cases).  Prints uncovered instances (should be none) and the final claim-5 tallies."""
from __future__ import annotations

import copy
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import oracle  # noqa: E402
import physical_checker as pc  # noqa: E402

COVERED_SUBS = {"confirmed_double_spend": "DS", "spent_by_txid_names_other_spender": "DS", "spent_by_txid_without_matching_input": "DS",
                "name_output_spk_differs_from_txs": "NS", "prev_input_not_in_tx_inputs": "PI"}


def targeted(sec_by: dict) -> dict[tuple, bool]:
    """Targeted physical repairs for the three incidental defects outside the bulk repair classes."""
    out = {}
    c = sec_by["d10-l1-bearer-anchor-exact-boundaries"]
    c2 = copy.deepcopy(c)
    ch = c2["inputs"]["steps"][1]["chain"]
    t = next(k for k in ch["txs"] if k.startswith("13ba8c10"))
    nb = next((b for b, h in ch["blocks"].items() if h == 749985), "ee" * 32)
    ch["blocks"][nb] = 749985
    ch["txs"][t]["confirmed_height"], ch["txs"][t]["block_hash"] = 749985, nb
    out[("d10-l1-bearer-anchor-exact-boundaries", "inputs.steps[1].chain")] = oracle.run_sec(c2) == (c["expected_verdict"], c["expected_refusal"])
    c = sec_by["d19-mc6-term-0x08-seal-missing-refuse"]
    c2 = copy.deepcopy(c)
    ch = c2["inputs"]["chain"]
    seal = next(k for k in ch["txs"] if k.startswith("5966309e"))
    for k, tx in ch["txs"].items():
        if any(i.get("prev_txid") == seal for i in tx.get("inputs") or []):
            for f in ("confirmed_height", "block_hash", "block_time"):
                tx.pop(f, None)
            tx["in_mempool"] = True
    out[("d19-mc6-term-0x08-seal-missing-refuse", "inputs.chain")] = oracle.run_sec(c2) == (c["expected_verdict"], c["expected_refusal"])
    c = sec_by["d19-mc3-v13-b2-fu-exact-h13-incomplete"]
    c2 = copy.deepcopy(c)
    ch = c2["inputs"]["chain"]
    for lin in ch["names"].values():
        for u in lin["updates"]:
            tx = ch["txs"].get(u["txid"])
            if tx and tx.get("confirmed_height") != u["confirmed_height"]:
                tx.update({"confirmed_height": u["confirmed_height"], "block_hash": u["block_hash"]})
    out[("d19-mc3-v13-b2-fu-exact-h13-incomplete", "inputs.chain")] = oracle.run_sec(c2) == (c["expected_verdict"], c["expected_refusal"])
    return out


def main() -> int:
    root = HERE.parents[3]
    lb = json.loads((HERE / "load_bearing_results.json").read_text())
    rows = {(r["cid"], r["path"], r["defect_class"]): r for r in lb["rows"]}
    res = pc.run(root)
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    sec_by = {c["id"]: c for c in sec["cases"]}
    tgt = targeted(sec_by)
    by_design, incidental_ok, uncovered, lb_inc = [], [], [], []
    for r in res["instances"]:
        if r["cls"] != "refuse":
            continue
        es = [v for v in r["violations"] if v["check"] == "e"]
        if not es:
            continue
        if r["cid"] in pc.BY_DESIGN:
            by_design.append(r["cid"])
            continue
        ok = True
        for v in es:
            cls = COVERED_SUBS.get(v["sub"])
            if cls:
                row = rows.get((r["cid"], r["path"], cls))
                if row is None:
                    ok = False
                elif row["load_bearing"]:
                    lb_inc.append((r["cid"], r["path"], cls))
            elif (r["cid"], r["path"]) in tgt:
                if not tgt[(r["cid"], r["path"])]:
                    lb_inc.append((r["cid"], r["path"], v["sub"]))
            else:
                ok = False
        (incidental_ok if ok else uncovered).append((r["cid"], r["path"], sorted({v["sub"] for v in es})))
    print(f"REFUSE ChainViews with hard ('e') defects: by-design={len(by_design)} incidental-covered={len(incidental_ok)} uncovered={len(uncovered)}")
    print("targeted repairs preserve verdict:", tgt)
    print("incidental load-bearing:", lb_inc)
    for u in uncovered:
        print("  UNCOVERED:", u)
    print("by-design list:", sorted(set(by_design)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

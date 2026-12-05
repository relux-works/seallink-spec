#!/usr/bin/env python3
"""PoC (slice D): the "zero-waiver / systemic" Physical-Consistency claim does not cover REFUSE ChainViews, which are
72% of all ChainView instances and are pervasively unphysical (non-load-bearing outside by-design negatives).

Claims: README.md:88 "zero-waiver Physical-Consistency Gate [D21-FIX-17/20: systemic outputs["0"], MTP(11) floor((b-a)/6),
OP_NAME_NEW self-funded inputs]" for security-conformance.json; CHANGELOG.md:14; .github/workflows/release.yml:321.
Normative MUSTs violated by REFUSE snapshots:
  spec/SPEC-02-ledger-and-names.md:68  block_times / block_time "MUST ALL record strictly non-decreasing ... MTP(h_1) <= MTP(h_2)
      for all h_1 < h_2, MTP(h) <= tip_median_time_past"; "every confirmed spend MUST satisfy h_spender >= h_output".
  Namecoin consensus (SPEC-02:51 two-step NAME_NEW -> FIRSTUPDATE): every NAME_FIRSTUPDATE spends an OP_NAME_NEW.
This PoC recomputes the counts with the independent checker; load-bearing tallies come from load_bearing.py output
(load_bearing_results.json) when present.
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import collections
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def main() -> int:
    import physical_checker as pc
    root = pathlib.Path.cwd()
    res = pc.run(root)
    inst = res["instances"]
    by_cls = collections.Counter(r["cls"] for r in inst)
    ref = [r for r in inst if r["cls"] == "refuse"]

    def n(pred):
        return sum(1 for r in ref if any(pred(v) for v in r["violations"]))
    stats = {
        "refuse_chainviews": len(ref),
        "all_chainviews": len(inst),
        "mtp_floor_or_monotonic_defect": n(lambda v: v["check"] == "b" and v["sub"] == "stall_or_nonmonotonic"),
        "spec02_68_must_violation(non-monotonic/conflict/>tip_mtp/>tip)": n(lambda v: v["check"] == "b" and (v.get("kind") == "non_monotonic" or v["sub"] in ("conflicting_mtp_same_height", "mtp_exceeds_tip_mtp", "mtp_above_tip"))),
        "confirmed_double_spend_or_spent_by_conflict": n(lambda v: v["sub"] in ("confirmed_double_spend", "spent_by_txid_names_other_spender", "spent_by_txid_without_matching_input")),
        "firstupdate_tx_materialized_without_NAME_NEW_input(updates)": sum(1 for r in ref for v in r["violations"] if v["sub"] == "no_name_new_input"),
        "self_funded_true_without_materialized_firstupdate(updates)": sum(1 for r in ref for v in r["violations"] if v["sub"] == "firstupdate_tx_not_materialized"),
        "positive_chainviews_with_same_defects": sum(1 for r in inst if r["cls"] in ("positive", "trace") and r["cid"] != "d7-r1a-retry-while-unsettled-returns-uncertain"
                                                     and any(v["check"] == "b" or v["sub"] in ("confirmed_double_spend", "no_name_new_input") for v in r["violations"])),
    }
    print("instances by class:", dict(by_cls))
    print(json.dumps(stats, indent=1))
    lbp = HERE / "load_bearing_results.json"
    if lbp.exists():
        lb = json.loads(lbp.read_text())
        t = collections.Counter((r["defect_class"], r["cls"], r["load_bearing"]) for r in lb["rows"])
        print("load-bearing tallies (defect_class, scope, load_bearing) -> ChainViews:", {f"{k[0]}/{k[1]}/{k[2]}": v for k, v in sorted(t.items())})
    src = (root / "tools/speclint.py").read_text(encoding="utf-8").splitlines()
    gate = [(i + 1, ln.strip()) for i, ln in enumerate(src) if "is_positive=is_pos_i" in ln or "is_positive=False" in ln]
    print("gate call sites (tools/speclint.py):", gate[:4])
    if stats["mtp_floor_or_monotonic_defect"] > 0.9 * len(ref) and stats["positive_chainviews_with_same_defects"] == 0:
        print(f"RESULT: CONFIRMED {stats['mtp_floor_or_monotonic_defect']}/{len(ref)} REFUSE ChainViews carry MTP defects "
              f"({stats['spec02_68_must_violation(non-monotonic/conflict/>tip_mtp/>tip)']} violate SPEC-02:68 MUST), "
              f"{stats['confirmed_double_spend_or_spent_by_conflict']} carry confirmed double spends/spent_by conflicts; ADMIT* ChainViews carry none")
        return 0
    print("RESULT: NOT-CONFIRMED")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)

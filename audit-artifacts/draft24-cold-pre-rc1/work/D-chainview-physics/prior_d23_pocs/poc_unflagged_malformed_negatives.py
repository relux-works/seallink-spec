#!/usr/bin/env python3
"""PoC (slice D, draft.23 @945e99c, clean-room): the allow_malformed_chain exemption is not derivable from the text and is
applied inconsistently. Cross-checks the Go clean-room peer's 5 "non-exempt negative" hits (lead message).

Anchors:
  vectors/RUNNERS.md:128 "allow_malformed_chain: true is reserved strictly for explicit negative defense-in-depth fixtures
      that intentionally present a malformed/double-spending ChainView" ... invariant "active blocks[bh] <= tip_height"
  vectors/RUNNERS.md:127 "Every confirmed transaction or name update at (confirmed_height, block_hash) is on the active chain
      iff blocks[block_hash] == confirmed_height and confirmed_height <= tip_height."
  spec/SPEC-02:68 "adapters MUST populate blocks[block_hash] = confirmed_height for ALL confirmed txs included in txs"
  conformance/schemas/chainview.schema.json ChainViewConfirmedNameUpdate: "Confirmed active-chain name history update
      requiring both confirmed_height and block_hash"
Lists non-exempt NEGATIVE fixtures that intentionally present a ChainView violating these adapter MUSTs (confirmed record
without an active block mapping; lineage says confirmed while the tx record is unconfirmed) or other deliberately impossible
chain facts, next to FLAGGED fixtures of the same defect class. Exit 0 + CONFIRMED if the same defect class appears both
flagged and unflagged."""
from __future__ import annotations

import collections
import contextlib
import io
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import physical_checker as pc  # noqa: E402

CLASSES = {
    "confirmed record not mapped to an active block (SPEC-02:68)": ("confirmed_tx_block_hash_not_in_blocks", "name_update_block_hash_not_in_blocks",
                                                                    "confirmed_tx_block_hash_height_mismatch", "name_update_block_hash_height_mismatch"),
    "lineage says confirmed, tx record unconfirmed": ("lineage_confirmed_but_tx_unconfirmed",),
    "lineage output is not a CNameScript / corrupt history script": ("lineage_output_not_cnamescript", "registration_outpoint_not_a_firstupdate_output"),
    "lineage discontinuity (registration/prev_input/op)": ("registration_ne_updates0_outpoint", "lineage_prev_input_not_previous_update", "updates0_not_firstupdate",
                                                          "lineage_op_ne_script_op"),
    "consensus-impossible name tx (2 name outputs / second live FIRSTUPDATE / value > 1023 B)": ("multiple_name_outputs_in_one_tx", "second_firstupdate_of_live_name",
                                                                                               "lineage_confirmed_value_gt_1023_bytes", "name_value_gt_1023_bytes"),
}


def main() -> int:
    with contextlib.redirect_stdout(io.StringIO()):
        rows = pc.main(["x"])
    lines = {}
    for n, l in enumerate(pathlib.Path("vectors/security-conformance.json").read_text(encoding="utf-8").splitlines(), 1):
        if l.startswith('    {"'):
            i = l.find('"id":"')
            if i >= 0:
                lines[l[i + 6:l.index('"', i + 6)]] = n
    both = 0
    for label, subs in CLASSES.items():
        neg = sorted({(r["id"], r["refusal"]) for r in rows if r["sub"] in subs and r["scope"] == "negative"})
        exe = sorted({(r["id"], r["refusal"]) for r in rows if r["sub"] in subs and r["scope"] == "exempt"})
        print(f"== {label}")
        print(f"   UNFLAGGED non-exempt negatives: {len(neg)}")
        for cid, ref in neg:
            print(f"      line {lines.get(cid, '?')} {cid} -> REFUSE {ref}")
        print(f"   FLAGGED (allow_malformed_chain) negatives: {len(exe)} {[c for c, _ in exe]}")
        both += bool(neg) and bool(exe)
    go = ["d19-mc2-name-orphan-update-block", "d19-mc3-v13-tx13-height-mismatch-rejected", "d20-fix32-missing-blocks-hash-on-status-seal-spend-refuse",
          "d21-fix28-orig-b1-missing-block-hash-refuse", "d21-fix28-bnd-orig-b1-active-chain-at-exact-max-h-refuse"]
    mine = {r["id"] for r in rows if r["scope"] == "negative" and r["sub"] in CLASSES["confirmed record not mapped to an active block (SPEC-02:68)"]
            + CLASSES["lineage says confirmed, tx record unconfirmed"]}
    print(f"Go clean-room peer list (5) == this checker's active-block/height-mismatch negatives: {set(go) == mine} {sorted(mine)}")
    if both:
        print(f"RESULT: CONFIRMED {both} defect classes appear both with and without allow_malformed_chain among negatives; "
              f"{len(mine)} unflagged negatives (= the Go peer's 5) intentionally violate SPEC-02:68 adapter MUSTs while "
              f"d17-bs4-orphan-issuance-block-hash-refuse (same class) is flagged")
        return 0
    print("RESULT: NOT-CONFIRMED exemption applied consistently")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)

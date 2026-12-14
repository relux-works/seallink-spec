"""H-S4-01 — Badge I, tier-3: `0x07` contract_anchor_txid failure codes contradict between SPEC-05 §2.2 step (4) and §2.2 item 2.

Statement. The numbered `verify_assent` order in SPEC-05 §2.2 step (4) maps a
`0x07` `contract_anchor_txid` that violates Witness Profile W to
`CHAIN_TX_CONSTRUCTION` and one confirmed below `operator_min_depth` to
`CHAIN_DEPTH_INSUFFICIENT`. SPEC-05 §2.2 item 2 (the D28 contract-anchor rule)
says "An invalid, unconfirmed, shallow, non-W or unrelated anchor returns
`CHAIN_FRAME_INVALID` without fallback." The reference follows item 2: its
single `_contract_anchor` helper returns None for every failure class and
`verify_assent` maps that to `CHAIN_FRAME_INVALID`, which step (4) forbids.
The published vectors `d26m-s6-assent-shallow-contract-anchor-depth-refuse` and
`d19-mc4-assent-contract-anchor-bad-witness-refuse` pin `CHAIN_FRAME_INVALID`,
so the outcome is fixed by vectors (tier-3); the stale step (4) text remains a
self-contradiction of the rulebook (SPEC-00 §1(1): disagreement = defective release).

Rulebook citations:
- spec/SPEC-05-contracts-and-credentials.md:43 — step (4): "Witness Profile `W` -> `CHAIN_FRAME_INVALID` / `CHAIN_TX_CONSTRUCTION`, AND confirmation depth `>= operator_min_depth` -> `CHAIN_DEPTH_INSUFFICIENT`"
- spec/SPEC-05-contracts-and-credentials.md:58 — "An invalid, unconfirmed, shallow, non-W or unrelated anchor returns `CHAIN_FRAME_INVALID` without fallback."
- spec/SPEC-00-architecture.md:113 — "If prose, schemas, registries, and test vectors disagree, the specification release is defective."
Code citations:
- tools/seallink_verifier.py:18109-18139 (`_contract_anchor`: depth / Witness W / 0x07 commitment / party-authored input all collapse to None)
- tools/seallink_verifier.py:11321-11324 (`verify_assent`: None -> `CHAIN_FRAME_INVALID`); 11546-11547 (`verify_contract_assents`), 18527-18528 (`verify_termination`), 18149-18151 (formation height for verdict/termination neutrality)

Inputs: deep copy of the published ADMIT vector `d28-assent-evidence-matching`
(confirmed party-authored 0x07 anchor at height 749505, tip 750010, depth 506).
DEMONSTRATION raises `operator_min_depth` to 507 (anchor one block too shallow);
CONTROL sets it to exactly 506.
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

SPEC = "spec/SPEC-05-contracts-and-credentials.md"
h.assert_text(SPEC, 43, "(4) optional `0x07` `contract_anchor_txid` verification")
h.assert_text(SPEC, 43, "confirmation depth `>= operator_min_depth` -> `CHAIN_DEPTH_INSUFFICIENT` [`D26-FIX-13` / `H-S4-16`]")
h.assert_text(SPEC, 58, "An invalid, unconfirmed, shallow, non-W or unrelated anchor returns `CHAIN_FRAME_INVALID` without fallback.")
h.assert_text("spec/SPEC-00-architecture.md", 113, "If prose, schemas, registries, and test vectors disagree, the specification release is defective.")

base = h.find_case("d28-assent-evidence-matching")
inp = base["inputs"]
anchor = inp["chain"]["txs"][inp["contract_anchor_txid"]]
depth = inp["chain"]["tip_height"] - anchor["confirmed_height"] + 1
h.check(depth == 506 and base["expected_verdict"] == "ADMIT", "SETUP", f"0x07 anchor depth {depth}")

shallow = copy.deepcopy(base)
shallow["inputs"]["operator_min_depth"] = depth + 1
demo = h.run_case(shallow)
h.check(demo == ("REFUSE", "CHAIN_FRAME_INVALID"), "DEMONSTRATION",
        f"0x07 anchor one block below operator_min_depth -> {demo}; SPEC-05:43 step (4) requires CHAIN_DEPTH_INSUFFICIENT, "
        "SPEC-05:58 requires CHAIN_FRAME_INVALID")

for cid in ("d26m-s6-assent-shallow-contract-anchor-depth-refuse", "d19-mc4-assent-contract-anchor-bad-witness-refuse"):
    pub = h.find_case(cid)
    got = h.run_case(pub)
    h.check(pub["expected_refusal"] == "CHAIN_FRAME_INVALID" and got == ("REFUSE", "CHAIN_FRAME_INVALID"), "DEMONSTRATION",
            f"published vector {cid} pins CHAIN_FRAME_INVALID (SPEC-05:58 reading) -> {got}")

exact = copy.deepcopy(base)
exact["inputs"]["operator_min_depth"] = depth
ctrl = h.run_case(exact)
h.check(ctrl == ("ADMIT", None), "CONTROL", f"same anchor at exactly operator_min_depth admits -> {ctrl}")

h.done("H-S4-01")

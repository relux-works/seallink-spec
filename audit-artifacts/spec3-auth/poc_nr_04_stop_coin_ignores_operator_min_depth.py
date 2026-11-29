#!/usr/bin/env python3
"""
PoC NR-04 (LOW) — `operator_min_depth` is NOT universal: the depth-2 row `stop_outpoint` is
accepted as live at any confirmation depth >= 1.

Normative text
  * SPEC-02 §6.1 (`SL-LDGR-011`): "Every standard revocable seal (grant seal, contract seal,
    credential seal, active guardian slot seal, device seal, member seal, auth seal, **row stop
    coin**) follows this deterministic state table (with `effective_depth = max(required_depth,
    operator_min_depth)` enforced unconditionally)"; creation tx at depth `< effective_depth`
    -> `unavailable` -> `SEAL_UNAVAILABLE`.

Verifier
  * `_verify_backing_grant_chain` Step 9 (and the mirrored code in `_validate_session_backing_grant`)
    hand-rolls the stop-coin check instead of calling `evaluate_seal`: it refuses only when the
    creation tx is unknown / unconfirmed / script-mismatched, and never compares its depth with
    `operator_min_depth`.

Impact is limited to reorg-safety of the stop coin itself (no direct false admit of an unauthorised
party), hence LOW; it is reported because the draft.16 changelog claims uniform
`operator_min_depth` enforcement across every seal check.

Exit status: 0 iff a stop coin at depth 2 is treated as live under `operator_min_depth = 3`
while `evaluate_seal` (the §6.1 table) reports the very same outpoint as `unavailable`.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import build_refusal_matrix as rm  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def run(fx: dict[str, Any], opmin: int) -> str:
    inputs = {**copy.deepcopy(fx), "operator_min_depth": opmin}
    return rm.execute_matrix_case({"runner": "invocation", "inputs": inputs}) or "ADMIT"


def main() -> int:
    f = rm._delegation_fx(notary_mode="optional_stop", with_stop=True)
    tip = f["chain"]["tip_height"]
    stop_tx = rm._h32("stop-tx")

    print(f"tip={tip}; stock stop coin confirmed at {f['chain']['txs'][stop_tx]['confirmed_height']}")
    c1 = run(f, 3)
    print(f"  control: all seals deep, operator_min_depth=3                      -> {c1}")

    shallow_stop = copy.deepcopy(f)
    shallow_stop["chain"]["txs"][stop_tx]["confirmed_height"] = tip - 1  # depth 2
    a = run(shallow_stop, 3)
    print(f"  attack : ROW STOP COIN at depth 2, operator_min_depth=3            -> {a}  (spec: SEAL_UNAVAILABLE)")

    # Control: the verifier's own SPEC-02 §6.1 state-table implementation on the SAME outpoint and SAME ledger view.
    rng = shallow_stop["bundle"]["grants"][0]["payload"]["delegate"]["groups"][0]["ranges"][0]
    stop_seal = {"script_policy": rng["stop_script_policy"], "txid": rng["stop_txid"], "vout": rng["stop_first"]}
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=rm.GENESIS_MAIN, operator_min_depth=3)
    state, c2, _ = v.evaluate_seal(stop_seal, sv.ChainView(copy.deepcopy(shallow_stop["chain"])), required_depth=1)
    print(f"  control: evaluate_seal(stop coin) on the same view, floor 3        -> {state}/{c2}")

    unconf = copy.deepcopy(f)
    unconf["chain"]["txs"][stop_tx]["confirmed_height"] = None
    c3 = run(unconf, 3)
    print(f"  control: row stop coin unconfirmed                                 -> {c3}")

    ok = c1 == "ADMIT" and c2 == "SEAL_UNAVAILABLE" and c3 == "SEAL_UNAVAILABLE" and a == "ADMIT"
    print()
    print("MISMATCH REPRODUCED: stop coin bypasses the operator_min_depth floor" if ok else "NOT REPRODUCED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

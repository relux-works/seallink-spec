#!/usr/bin/env python3
"""PoC (slice D, claim 1): a non-malformed-frame REFUSE vector relies on a bare `opreturn_hex` tx with `outputs: {}`.

Normative anchors:
  vectors/RUNNERS.md:115  "Every valid or prerequisite transaction carrying an SLNK OP_RETURN MUST materialize its real
                          zero-value indexed output ... a transaction with opreturn_hex and empty outputs: {} is reserved
                          strictly for malformed-frame negative fixtures and MUST NOT be treated as a valid zero-value SLNK output."
  conformance/schemas/chainview.schema.json:209-215  opreturn_hex "retained for negative malformed-frame test fixtures only"
  spec/SPEC-02-ledger-and-names.md:68  "OP_RETURN extraction precedence on ChainViewTx is strictly opreturns[] > 6a outputs{} >
                          deprecated opreturn_hex"   (i.e. SPEC-02 still extracts from the bare field)
Claim under test: CHANGELOG.md:14 "Closed all opreturn_hex outputs["0"] omissions (D21-FIX-17)".

Steps: (1) locate every tx carrying opreturn_hex in all suites; (2) decode its SLNK frame per SPEC-02 §5.2;
(3) for the well-formed-frame tx whose case is not a frame refusal, re-run the reference oracle with the bare field
materialized (outputs["0"]) and with the bare field stripped.  If stripping changes the verdict, the frame is consumed
on the path to the published refusal, i.e. the tx is a *prerequisite* and the reference treats `opreturn_hex` +
`outputs: {}` as a valid SLNK output -- exactly what RUNNERS.md:115 forbids.
Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error."""
from __future__ import annotations

import copy
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from pc_primitives import decode_slnk  # noqa: E402

CID = "d20-fix34-seal-tx-same-block-funding-refuse"


def main() -> int:
    root = pathlib.Path.cwd()
    sec = json.loads((root / "vectors/security-conformance.json").read_text(encoding="utf-8"))
    hits = []
    for c in sec["cases"]:
        chains = [("inputs.chain", c["inputs"].get("chain"))] + [
            (f"inputs.{lk}[{i}].chain", s.get("chain")) for lk in ("steps", "pre_restart_steps", "post_restart_steps")
            for i, s in enumerate(c["inputs"].get(lk) or []) if isinstance(s, dict)]
        for p, ch in chains:
            for tid, tx in ((ch or {}).get("txs") or {}).items():
                if isinstance(tx, dict) and "opreturn_hex" in tx:
                    o0 = (tx.get("outputs") or {}).get("0")
                    exact = isinstance(o0, dict) and o0.get("script_pubkey_hex") == tx["opreturn_hex"] and o0.get("value_sat") == 0
                    hits.append({"case": c["id"], "path": p, "txid": tid, "expected": (c["expected_verdict"], c["expected_refusal"]),
                                 "outputs": tx.get("outputs"), "exact_outputs0": exact, "frame": decode_slnk(tx["opreturn_hex"])})
    print(f"txs carrying opreturn_hex in security-conformance.json: {len(hits)}")
    for h in hits:
        print(f"  {h['case']} {h['txid'][:12]} expected={h['expected']} outputs0_exact={h['exact_outputs0']} "
              f"outputs={'{}' if h['outputs'] == {} else 'present'} frame={h['frame']}")
    target = next((h for h in hits if h["case"] == CID), None)
    if target is None:
        print("RESULT: NOT-CONFIRMED target case not found")
        return 1
    import oracle  # reference oracle, used only to decide load-bearing-ness
    case = next(c for c in sec["cases"] if c["id"] == CID)
    base = oracle.run_sec(case)
    mat = copy.deepcopy(case)
    tx = mat["inputs"]["chain"]["txs"][target["txid"]]
    tx["outputs"] = {"0": {"script_pubkey_hex": tx.pop("opreturn_hex"), "value_sat": 0}}
    materialized = oracle.run_sec(mat)
    strip = copy.deepcopy(case)
    strip["inputs"]["chain"]["txs"][target["txid"]].pop("opreturn_hex")
    stripped = oracle.run_sec(strip)
    print(f"expected={target['expected']} baseline={base} materialized_outputs0={materialized} bare_field_stripped={stripped}")
    ok = (target["outputs"] == {} and target["frame"]["ok"] and target["expected"][1] != "CHAIN_FRAME_INVALID"
          and base == target["expected"] and materialized == target["expected"] and stripped != target["expected"])
    if ok:
        print(f"RESULT: CONFIRMED {CID}: well-formed 0x01 frame carried only by bare opreturn_hex with outputs={{}} is consumed "
              f"on the path to {target['expected'][1]} (stripped -> {stripped[1]}); not a malformed-frame fixture")
        return 0
    print("RESULT: NOT-CONFIRMED bare-opreturn prerequisite not reproduced")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"RESULT: NOT-CONFIRMED error {type(e).__name__}: {e}")
        sys.exit(2)

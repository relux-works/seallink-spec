#!/usr/bin/env python3
"""PC-12 (= S2-H20 = S2 contradiction C6): `chain_patch` merge semantics for the `outputs` map.

Class: II (two bullets of the same normative RUNNERS paragraph contradict; harness-only)
Severity: LOW (conformance traces only; no production path applies chain patches)

Claim
-----
RUNNERS.md:346 defines an exact recursive RFC 7396 merge in which every JSON object is merged
key by key.  RUNNERS.md:347 then says "Lists (e.g., `outputs`, `updates`, `opreturns`) are
replaced wholesale".  But `txs[txid].outputs` is a vout-keyed MAP (RUNNERS.md:137,
conformance/schemas/chainview.schema.json ChainViewTx.outputs is `"type": "object"`), which
RFC 7396 merges recursively.  The reference (`ChainView.apply_patch`) merges `outputs`
recursively.  A clean-room trace runner that follows line 347 literally replaces the map.

Diverging input (contradiction C6): a step patch `{"txs": {T: {"outputs": {"0": {"spent_by_txid": S}}}}}`
  reference (RFC 7396)            -> output keeps its script_pubkey_hex -> evaluate_seal: SEAL_SPENT
  RUNNERS:347 literal (wholesale) -> script_pubkey_hex and sibling vouts dropped -> schema-invalid
                                     ChainView, evaluate_seal: SEAL_UNAVAILABLE
On the shipped trace-01 step-3 patch (which repeats the script) both readings give the same
verdicts, but the literal reading silently deletes the spent sibling output 565e…:1 from state.

Control: the patch that repeats `script_pubkey_hex` (trace-01 shape) gives SEAL_SPENT under both
readings, so the harness distinguishes only the map-vs-list interpretation.

Spec anchors
  vectors/RUNNERS.md:346  (recursive RFC 7396 algorithm)
  vectors/RUNNERS.md:347  ("Lists (e.g., `outputs`, ...) are replaced wholesale")
  vectors/RUNNERS.md:137  (`txs[txid].outputs` is a map keyed by decimal vout)
  conformance/schemas/chainview.schema.json:222-226 (outputs is an object of ChainViewOutput, which requires script_pubkey_hex)
Code anchors
  tools/seallink_verifier.py:2729-2744 (ChainView._merge_patch / apply_patch: recursive for every dict)
  tools/speclint.py:331-332             (trace runner applies chain_patch via apply_patch)

Proposed minimal fix
  Edit RUNNERS.md:347 to "Arrays (e.g., `updates`, `opreturns`, `inputs`) are replaced wholesale;
  JSON objects, including the `outputs` map, merge recursively".
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import nc_rpc_adapter as nca  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402,F401
import seallink_verifier as sv  # noqa: E402

ID = "PC-12"
SEAL_TX = "565ecad7166da08aef0a1c3f3c2ae693f1366e34040d7a8c908868bde0deab53"
SPEND_TX = "2b8fe055c6b40eb4865d081c83503d458657dbd992f4ad5e4ecd0771b075e7e1"


def literal_runners_347(target: dict[str, Any], patch: dict[str, Any]) -> None:
    """RUNNERS.md:346 recursion, except that `outputs` (named a list on :347) is replaced wholesale."""
    for k, v in patch.items():
        if v is None:
            target.pop(k, None)
        elif isinstance(v, dict) and k != "outputs":
            if not isinstance(target.get(k), dict):
                target[k] = {}
            literal_runners_347(target[k], v)
        else:
            target[k] = copy.deepcopy(v)


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    t1 = json.loads((ROOT / "vectors/trace-01-mail-offline-revoke.json").read_text(encoding="utf-8"))
    init = t1["initial_chain_state"]
    seal = t1["grant"]["object"]["payload"]["revocation"]["seal"]
    assert (seal["txid"], seal["vout"]) == (SEAL_TX, 0)
    assert sv.validate_against_schema(cv_schema, init) is None
    step3 = next(st for st in t1["steps"] if SEAL_TX in st.get("chain_patch", {}).get("txs", {}))["chain_patch"]
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)

    def evaluate(patch: dict[str, Any], literal: bool) -> tuple[bool, str | None, list[str]]:
        if literal:
            raw = copy.deepcopy(init)
            literal_runners_347(raw, patch)
            ch = sv.ChainView(raw)
        else:
            ch = sv.ChainView(init)
            ch.apply_patch(patch)
        _, err, _ = v.evaluate_seal(seal, ch, required_depth=1)
        return sv.validate_against_schema(cv_schema, ch.raw) is None, err, sorted(ch.raw["txs"][SEAL_TX]["outputs"])

    # Control: shipped trace-01 step-3 patch (repeats script_pubkey_hex): same verdict both ways.
    ctl_ref = evaluate(step3, literal=False)
    ctl_lit = evaluate(step3, literal=True)
    print(f"trace-01 step-3 patch  reference: schema_ok={ctl_ref[0]} seal={ctl_ref[1]} vouts={ctl_ref[2]}")
    print(f"trace-01 step-3 patch  RUNNERS:347 literal: schema_ok={ctl_lit[0]} seal={ctl_lit[1]} vouts={ctl_lit[2]}  (spent sibling vout 1 silently dropped)")
    control_ok = ctl_ref[1] == ctl_lit[1] == "SEAL_SPENT" and ctl_ref[2] == ["0", "1"] and ctl_lit[2] == ["0"]

    # Diverging input (C6): the patch names only the changed member of the map entry.
    c6 = copy.deepcopy(step3)
    c6["txs"][SEAL_TX] = {"outputs": {"0": {"spent_by_txid": SPEND_TX}}}
    d_ref = evaluate(c6, literal=False)
    d_lit = evaluate(c6, literal=True)
    print(f"C6 partial-map patch   reference: schema_ok={d_ref[0]} seal={d_ref[1]}")
    print(f"C6 partial-map patch   RUNNERS:347 literal: schema_ok={d_lit[0]} seal={d_lit[1]}")
    defect_ok = d_ref[:2] == (True, "SEAL_SPENT") and d_lit[:2] == (False, "SEAL_UNAVAILABLE")

    if control_ok and defect_ok:
        print("RUNNERS:346 (recursive objects) and RUNNERS:347 ('outputs' list, replaced wholesale) give different trace states/verdicts.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"control_ok={control_ok} defect_ok={defect_ok}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())

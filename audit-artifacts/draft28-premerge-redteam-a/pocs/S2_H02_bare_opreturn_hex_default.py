#!/usr/bin/env python3
"""S2-H02 (iii): a bare `opreturn_hex` on a name-update record is honored as a zero-value SLNK
frame with an implicit value, even when the authoritative `txs[txid].outputs{}` map is fully
materialized and contains no OP_RETURN at all.

Class: II (reference behavior vs a literal reading of SPEC-02 §5.2 / RUNNERS §2.3 / schema text;
       the reference cold observer never emits this shape, so no adapter-reachable exploit)
Severity: LOW (ChainView ABI / clean-room determinism)

Claim
-----
SPEC-02:274 (outer envelope, "always FIRST"): every SLNK OP_RETURN output needs a
"strictly explicit integer `value_sat == 0`"; any violation refuses CHAIN_FRAME_INVALID.
RUNNERS.md:137: `txs[txid].outputs` "is authoritative for ALL monetary values (value_sat == 0
for SLNK outputs)", every valid transaction carrying SLNK "MUST materialize its real zero-value
indexed output", and bare `opreturn_hex` is "retained exclusively for malformed-frame negative
fixtures".  chainview.schema.json ChainViewTx.opreturn_hex says the same ("positive, UNCERTAIN,
and prerequisite transactions MUST materialize indexed outputs").

The reference merge (`_collect_rec_opreturns`) appends a bare `opreturn_hex` as an unindexed
output whose value defaults to 0 (`source.get("opreturn_value_sat", 0)`; that key is not even
allowed by the closed schema), and ignores it only when `outputs == {}`.  Name-update records
have no `outputs` member, so a bare `opreturn_hex` there always becomes a valid zero-value
frame.  Below, an owner-authored update gets a critical forward-only 0x15 frame ONLY as a bare
`opreturn_hex`, while `txs[txid].outputs` materializes every output and has no OP_RETURN:
  reference            -> REFUSE ORIGIN_STATUS_INCOMPLETE (frame honored, value assumed 0)
  SPEC-02:274 literally -> REFUSE CHAIN_FRAME_INVALID   (no explicit integer value_sat)
  RUNNERS:137 literally -> ADMIT (authoritative outputs map has no SLNK output; bare field is
                           for negative fixtures only)

Controls on the same code path: no frame -> ADMIT; the same frame with an explicit
`value_sat: 0` -> ORIGIN_STATUS_INCOMPLETE; with an explicit `value_sat: 1000` ->
CHAIN_FRAME_INVALID (so the value rule is enforced whenever a value is present, and the bare
field is the only way to skip it).

Spec anchors
  spec/SPEC-02-ledger-and-names.md:68   (merge ALL sources; NEVER default omitted value_sat in outputs{})
  spec/SPEC-02-ledger-and-names.md:274  (strictly explicit integer value_sat == 0, envelope first)
  vectors/RUNNERS.md:137                (outputs map authoritative; bare opreturn_hex for negative fixtures only)
  conformance/schemas/chainview.schema.json:228-234 (ChainViewTx.opreturn_hex description)
Code anchors
  tools/seallink_verifier.py:3523-3525  (bare opreturn_hex -> value_sat defaults to 0 unless outputs == {})
  tools/seallink_verifier.py:3569-3573  (value check only sees the defaulted value)
  tools/seallink_verifier.py:33932      (reference self-test pins the bare-field-is-valid behavior)

Proposed minimal fix
  Treat a bare `opreturn_hex` as carrying no explicit value: never let it create a valid frame
  (fail closed CHAIN_FRAME_INVALID if it is an SLNK script that no indexed explicit-zero output
  matches), or drop the field from the ABI.  Alternatively state in SPEC-02/RUNNERS that a bare
  `opreturn_hex` on a name-update record is an implicit zero-value output.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import nc_rpc_adapter as nca  # noqa: E402,F401
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "S2-H02"
CASE_ID = "bnd-name-history-exact-max-steps-admit"


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    cv_schema = json.loads((ROOT / "conformance/schemas/chainview.schema.json").read_text(encoding="utf-8"))
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    name = base["inputs"]["name"]

    # Reserved critical forward-only SLNK action 0x15 with a 32-byte direct push (outer envelope valid).
    frame = bytes.fromhex("6a05534c4e4b15") + bytes([32]) + b"\x01" * 32
    assert sl.is_slnk_opreturn(frame)
    assert sl.decode_opreturn_with_criticality(frame) == {"action": "0x15", "critical_scope": "forward_only"}

    def run(extra_fields: dict) -> tuple[bool, tuple]:
        """Add `extra_fields` to the owner-authored tip update record, then run the official runner."""
        case = copy.deepcopy(base)
        chain = case["inputs"]["chain"]
        tip_upd = chain["names"][name]["updates"][-1]
        tip_upd.update(copy.deepcopy(extra_fields))
        return sv.validate_against_schema(cv_schema, chain) is None, bss.execute_security_case(case)

    tip_txid = base["inputs"]["chain"]["names"][name]["updates"][-1]["txid"]
    outs = base["inputs"]["chain"]["txs"][tip_txid]["outputs"]
    assert outs and not any(o["script_pubkey_hex"].startswith("6a") for o in outs.values()), "authoritative outputs map has no OP_RETURN"

    base_res = run({})
    bare_res = run({"opreturn_hex": frame.hex()})
    zero_res = run({"opreturns": [{"script_pubkey_hex": frame.hex(), "value_sat": 0, "vout": 1}]})
    paid_res = run({"opreturns": [{"script_pubkey_hex": frame.hex(), "value_sat": 1000, "vout": 1}]})
    print(f"no frame                                  schema_ok={base_res[0]} -> {base_res[1]}")
    print(f"bare opreturn_hex only (no value at all)  schema_ok={bare_res[0]} -> {bare_res[1]}")
    print(f"explicit opreturns value_sat=0            schema_ok={zero_res[0]} -> {zero_res[1]}")
    print(f"explicit opreturns value_sat=1000         schema_ok={paid_res[0]} -> {paid_res[1]}")

    control_ok = (
        base_res == (True, ("ADMIT", None))
        and zero_res == (True, ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
        and paid_res == (True, ("REFUSE", "CHAIN_FRAME_INVALID"))
    )
    # Defect: the bare field (no explicit value, absent from the authoritative indexed outputs map)
    # is honored exactly like an explicit zero-value output.
    defect_ok = bare_res == (True, ("REFUSE", "ORIGIN_STATUS_INCOMPLETE"))
    if control_ok and defect_ok:
        print("Bare opreturn_hex bypasses the explicit value_sat==0 envelope rule and overrides the authoritative outputs map.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"control_ok={control_ok} defect_ok={defect_ok}")
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""PoC L-03: ChainViewNameUpdate without confirmed_height is schema-valid and silently skipped (fail-open).

SPEC-02 §2.2 (names row) lists the lineage update fields as `txid, vout, op, confirmed_height, block_time?, ...`
(confirmed_height NOT optional) and requires active-chain verification of every name-history tx; the closed ABI
schema conformance/schemas/chainview.schema.json#/$defs/ChainViewNameUpdate requires only
["op","txid","vout","output_script_hex","owner_policy"].  The reference verifier skips any update whose
confirmed_height is absent in the D18-M08 active-chain check, the origin scan, the role-continuity walk and the
SLNK criticality walk (`if uh_conf is None: continue`).

We add one owner-authored self-update U_mid (h=748500) carrying a well-formed critical 0x15 frame to the issuer
lineage of the shipped ADMIT vector `d7-b01-control-owner-mailbox-admit`:
  * with confirmed_height+block_hash  -> REFUSE ORIGIN_STATUS_INCOMPLETE (correct, frame is critical)
  * same update, confirmed_height/block_hash omitted (still schema-valid) -> ADMIT (frame ignored).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.dont_write_bytecode = True  # never write __pycache__ into the repo
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

CASE_ID = "d7-b01-control-owner-mailbox-admit"


def build(with_height: bool) -> dict:
    d = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    c = copy.deepcopy(next(x for x in d["cases"] if x["id"] == CASE_ID))
    ch = c["inputs"]["chain"]
    lin = ch["names"]["id/alice"]
    fu, upd = lin["updates"]
    pol = fu["owner_policy"]
    mid_txid = sl.sha256(b"ledger-audit-umid").hex()
    mid_bh = sl.sha256(b"ledger-audit-umid-block").hex()
    frame = sl.encode_opreturn(0x01, sl.sha256(b"x").hex()).hex().replace("6a05534c4e4b01", "6a05534c4e4b15", 1)
    umid = {
        "op": "NAME_UPDATE", "txid": mid_txid, "vout": 0,
        "output_script_hex": upd["output_script_hex"], "owner_policy": pol,
        "prev_input": {"sighash_bytes": [1], "txid": fu["txid"], "vout": 0, "witness_policy": pol},
        "opreturns": [{"script_pubkey_hex": frame, "value_sat": 0, "vout": 1}],
    }
    if with_height:
        umid.update({"confirmed_height": 748500, "block_hash": mid_bh, "block_time": fu["block_time"]})
        ch["blocks"][mid_bh] = 748500
    upd["prev_input"] = {"sighash_bytes": [1], "txid": mid_txid, "vout": 0, "witness_policy": pol}
    lin["updates"] = [fu, umid, upd]
    return c


def validate_chainview(obj: dict) -> str | None:
    """Validate against conformance/schemas/chainview.schema.json with the repo's schemas/ as $ref registry."""
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012
    res = []
    for sp in sorted((ROOT / "schemas").glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        res.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    cv = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    res.append((cv["$id"], Resource.from_contents(cv, default_specification=DRAFT202012)))
    val = Draft202012Validator({"$ref": cv["$id"]}, registry=Registry().with_resources(res))
    errs = list(val.iter_errors(obj))
    return None if not errs else f"{len(errs)} errors, first: {errs[0].message[:200]}"


def main() -> int:
    a = build(True)
    b = build(False)
    err_schema = validate_chainview(b["inputs"]["chain"])
    print("chainview.schema.json validation of the snapshot WITHOUT confirmed_height:", "VALID" if err_schema is None else err_schema)
    ra = bss.execute_security_case(a)
    rb = bss.execute_security_case(b)
    print("U_mid(0x15 critical frame) with confirmed_height   ->", ra)
    print("U_mid(0x15 critical frame) without confirmed_height ->", rb)
    if err_schema is None and ra == ("REFUSE", "ORIGIN_STATUS_INCOMPLETE") and rb == ("ADMIT", None):
        print("CONFIRMED: a schema-valid ChainView whose name update omits confirmed_height makes the reference silently "
              "ignore that update's critical SLNK frame (ADMIT instead of ORIGIN_STATUS_INCOMPLETE)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

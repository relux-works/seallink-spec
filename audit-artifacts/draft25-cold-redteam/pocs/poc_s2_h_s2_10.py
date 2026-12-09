#!/usr/bin/env python3
"""
PoC for H-S2-10 (Class I, HIGH):
SLNK OP_RETURN Framing & ChainView Extraction Bugs in `tools/seallink_verifier.py` & `tools/seallink_ref.py`:
  1. Schema-valid `"opreturns": []` shadows `"outputs"` and `"opreturn_hex"` in `_extract_slnk_bytes_strict`
     (`tools/seallink_verifier.py:2659-2675`), silently hiding confirmed `0x0b`/`0x13`/`0x15` frames!
  2. `resolve_name` (L3673) & `_scan_confirmed_0x0b_breaks` (L4104) never consult `chain.txs[u["txid"]]`
     when optional `opreturns`/`opreturn_hex` is omitted on `ChainViewNameUpdate`, silently hiding confirmed `0x0b`!
  3. Omitted optional `ChainViewOutput.value_sat` defaults to `0` (`L2670, 2684`) instead of failing closed.
  4. `decode_opreturn_with_criticality` (`tools/seallink_ref.py:3047`) accepts `0x02`-only `loc_type=0x02`
     (`batch_manifest_sha256` per `registry/opreturn-actions.json`) on `0x20..0x2f` advisory frames.
  5. `is_slnk_opreturn` (`tools/seallink_ref.py:3012`) ignores non-minimal `"SLNK"` pushes (`6a 4c 05 SLNK ...`),
     allowing a tx carrying one canonical `SLNK` + one non-minimal `"SLNK"` output to bypass duplicate-SLNK rejection.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv


def _validate_chainview_schema(cv_raw: dict) -> list[str]:
    resources = []
    for sp in list((ROOT / "schemas").glob("*.schema.json")) + list((ROOT / "conformance" / "schemas").glob("*.schema.json")):
        doc = json.loads(sp.read_text(encoding="utf-8"))
        resources.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    cv_doc = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    val = Draft202012Validator(cv_doc, registry=Registry().with_resources(resources))
    return [e.message for e in val.iter_errors(cv_raw)]


def main() -> None:
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True) == "WIRE_MEMBER"
    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen, enforce_schemas=True, require_jsonschema=True)

    pol1 = {"kind": "key", "pk": sl.compressed_pubkey(sl.sha256(b"h-s2-10-p1"))}
    spk1, _ = sl.compile_script_policy(pol1)
    k_cred = sl.xonly_pubkey(sl.sha256(b"h-s2-10-cred"))
    name = "id/slnk-test"
    t0 = sl.sha256(b"h-s2-10-t0").hex()
    t1 = sl.sha256(b"h-s2-10-t1").hex()
    bh100 = sl.sha256(b"h-s2-10-b100").hex()
    bh105 = sl.sha256(b"h-s2-10-b105").hex()
    bh110 = sl.sha256(b"h-s2-10-b110").hex()
    now = 1700010000

    iss_pin = {"name": name, "registration": {"txid": t0, "vout": 0}}
    brk_obj = {
        "type": "seallink-credential-break/1",
        "genesis": gen,
        "issuer": iss_pin,
        "role": "cred",
        "compromised_policy": {"m": 1, "pks": [k_cred]},
        "h_c": 100,
        "name_input": {"txid": t0, "vout": 0},
    }
    opret_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), h_c=100)
    val_b = sl.jcs_encode({"link": {"cred": k_cred}})
    u0 = {
        "op": "NAME_FIRSTUPDATE", "txid": t0, "vout": 0, "confirmed_height": 100, "block_hash": bh100,
        "owner_policy": pol1, "firstupdate_self_funded": True,
        "output_script_hex": sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=b"\x10" * 20, value=val_b).hex(),
    }
    u1_base = {
        "op": "NAME_UPDATE", "txid": t1, "vout": 0, "confirmed_height": 105, "block_hash": bh105,
        "owner_policy": pol1,
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk1, name=name.encode(), value=val_b).hex(),
        "prev_input": {"txid": t0, "vout": 0, "witness_policy": pol1, "sighash_bytes": [0x01]},
    }

    def _mk_cv(u1: dict, txs: dict) -> dict:
        return {
            "network": "regtest", "genesis": gen, "tip_height": 110, "tip_hash": bh110, "now": now,
            "clock_watermark": now - 10, "tip_header_time": now - 60, "tip_first_sight": now - 60,
            "in_ibd": False, "txindex": True, "node_reachable": True, "best_header_height": 110,
            "comparison_peers": [{"id": "p1", "healthy": True, "height": 110, "hash_at_tip": bh110}],
            "observation_bracket": {
                "consistent": True,
                "start": {"height": 110, "hash": bh110, "now": now},
                "end": {"height": 110, "hash": bh110, "now": now},
            },
            "blocks": {bh100: 100, bh105: 105, bh110: 110},
            "names": {name: {"registration": {"txid": t0, "vout": 0}, "updates": [u0, u1]}},
            "txs": txs,
        }

    # =========================================================================
    # BUG 1: Schema-valid "opreturns": [] shadows "opreturn_hex" (and "outputs")!
    # =========================================================================
    u1_empty_oprets = {**u1_base, "opreturns": [], "opreturn_hex": opret_0b.hex()}
    cv_1 = _mk_cv(u1_empty_oprets, {})
    assert not _validate_chainview_schema(cv_1), "Schema should accept opreturns: []"
    nrec_1, err_1 = v.resolve_name(name, sv.ChainView(cv_1))
    assert err_1 is None and nrec_1 is not None
    # Confirmed 0x0b break is COMPLETELY HIDDEN!
    assert nrec_1["_compromised_breaks"] == [], f"Expected hidden 0x0b via opreturns:[], got {nrec_1['_compromised_breaks']}"
    assert v._policy_compromised_cutoff(nrec_1, iss_pin, "cred", {"m": 1, "pks": [k_cred]}, sv.ChainView(cv_1)) is None

    # Negative control for Bug 1: removing "opreturns": [] exposes the confirmed 0x0b break!
    cv_1_ctrl = _mk_cv({**u1_base, "opreturn_hex": opret_0b.hex()}, {})
    nrec_1c, _ = v.resolve_name(name, sv.ChainView(cv_1_ctrl))
    assert v._policy_compromised_cutoff(nrec_1c, iss_pin, "cred", {"m": 1, "pks": [k_cred]}, sv.ChainView(cv_1_ctrl)) == 100

    # =========================================================================
    # BUG 2: Confirmed 0x0b placed only in chain.txs[t1] (omitted on update) is missed!
    # =========================================================================
    cv_2 = _mk_cv(u1_base, {
        t1: {
            "confirmed_height": 105, "block_hash": bh105, "in_mempool": False,
            "outputs": {
                "0": {"script_pubkey_hex": u1_base["output_script_hex"], "value_sat": 1000},
                "1": {"script_pubkey_hex": opret_0b.hex(), "value_sat": 0},
            },
            "opreturns": [{"script_pubkey_hex": opret_0b.hex(), "value_sat": 0, "vout": 1}],
        }
    })
    assert not _validate_chainview_schema(cv_2)
    nrec_2, _ = v.resolve_name(name, sv.ChainView(cv_2))
    assert nrec_2["_compromised_breaks"] == [], "resolve_name missed 0x0b in chain.txs[t1]"
    brks_2, serr_2 = v._scan_confirmed_0x0b_breaks(cv_2["names"][name], sv.ChainView(cv_2))
    assert serr_2 is None and brks_2 == [], "_scan_confirmed_0x0b_breaks missed 0x0b in chain.txs[t1]"

    # =========================================================================
    # BUG 3: Omitted optional ChainViewOutput.value_sat defaults to 0 (L2670, L2684)!
    # =========================================================================
    tx_no_val = {"outputs": {"0": {"script_pubkey_hex": opret_0b.hex()}}}  # value_sat omitted (schema-valid!)
    slnk_b3, bad_b3 = sv.Tier1Verifier._extract_slnk_bytes_strict(tx_no_val)
    assert slnk_b3 == opret_0b and bad_b3 is False
    # Negative control: explicit non-zero value_sat IS rejected
    assert sv.Tier1Verifier._extract_slnk_bytes_strict({"outputs": {"0": {"script_pubkey_hex": opret_0b.hex(), "value_sat": 546}}}) == (None, True)

    # =========================================================================
    # BUG 4: decode_opreturn_with_criticality (L3047) permits 0x02-only loc_type=0x02
    # on 0x20..0x2f advisory frames (violating registry/opreturn-actions.json)!
    # =========================================================================
    adv_payload = bytes([0x01]) + (b"\xaa" * 32) + bytes([0x02]) + (b"\xbb" * 32)
    adv_script = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x20]) + sl._push_data(adv_payload)
    dec_adv = sl.decode_opreturn_with_criticality(adv_script)
    assert dec_adv["advisory"] is True and dec_adv["loc_type"] == "0x02"
    # Negative control: loc_type=0x02 IS rejected on action 0x01
    act1_bad = bytes([0x6A, 0x05]) + b"SLNK" + bytes([0x01]) + sl._push_data(adv_payload)
    try:
        sl.decode_opreturn_with_criticality(act1_bad)
        raise AssertionError("Expected CHAIN_FRAME_INVALID for loc_type=0x02 on 0x01")
    except ValueError as exc:
        assert str(exc) == "CHAIN_FRAME_INVALID"

    # =========================================================================
    # BUG 5: is_slnk_opreturn (L3012) ignores non-minimal "SLNK" push (6a 4c 05 SLNK ...)
    # =========================================================================
    non_min_slnk = bytes([0x6A, 0x4C, 0x05]) + b"SLNK" + bytes([0x0B]) + sl._push_data(bytes([0x01]) + b"\x11" * 41)
    assert sl.is_slnk_opreturn(non_min_slnk) is False
    # A tx with 1 canonical SLNK + 1 non-minimal "SLNK" OP_RETURN passes _extract_slnk_bytes_strict!
    slnk_b5, bad_b5 = sv.Tier1Verifier._extract_slnk_bytes_strict({
        "opreturns": [
            {"script_pubkey_hex": opret_0b.hex(), "value_sat": 0},
            {"script_pubkey_hex": non_min_slnk.hex(), "value_sat": 0},
        ]
    })
    assert slnk_b5 == opret_0b and bad_b5 is False
    # Negative control: two canonical SLNK frames ARE rejected (None, True)
    assert sv.Tier1Verifier._extract_slnk_bytes_strict({
        "opreturns": [
            {"script_pubkey_hex": opret_0b.hex(), "value_sat": 0},
            {"script_pubkey_hex": opret_0b.hex(), "value_sat": 0},
        ]
    }) == (None, True)

    print("PASS H-S2-10 (Class I, HIGH): Confirmed all 5 SLNK/ChainView bugs (empty opreturns:[] shadow, ignored chain.txs[u.txid], omitted value_sat->0, advisory loc_type=0x02, non-minimal SLNK push).")


if __name__ == "__main__":
    main()

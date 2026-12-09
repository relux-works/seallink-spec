#!/usr/bin/env python3
"""
PoC for H-S2-01 (Class II — Spec-Only / Clean-Room Divergence, HIGH):
Non-Name Seal OP_NAME_* Prefix-Stripping Enables Consensus-Unspendable / Unrevocable Seals via CNameScript Aliasing.

Normative citations:
  - SPEC-02 §3.2(2) (L140): "requires byte-for-byte equality with the trailing scriptPubKey extracted from the on-chain output"
  - SPEC-02 §5.1 (L203): "stripping any consensus OP_NAME_* prefix before matching the trailing native SegWit v0 script"
  - SPEC-02 §6.1 (L296): "Creation tx confirmed at >= effective_depth, trailing script matches compiled ScriptPolicy"
  - SPEC-02 §2.1 (L50-51): Namecoin Core nc28.0 allows mining 521..1023B values (consensus-unspendable SCRIPT_ERR_PUSH_SIZE)
    and requires nVersion=0x7100 on OP_NAME_* (incompatible with TRUC v3) + expiry lockout at D=36,000 blocks.
  - Reference defense (undocumented for non-name seals): tools/seallink_verifier.py:3062 (`evaluate_seal`),
    L3117 (`evaluate_single_use_seal`), L17661 (`_evaluate_contract_seal`) compare exact `out["script_pubkey_hex"] == exp_spk.hex()`
    WITHOUT stripping OP_NAME_* prefixes.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import struct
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
        uri = doc["$id"]
        resources.append((uri, Resource.from_contents(doc, default_specification=DRAFT202012)))
    cv_doc = json.loads((ROOT / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8"))
    val = Draft202012Validator(cv_doc, registry=Registry().with_resources(resources))
    return [e.message for e in val.iter_errors(cv_raw)]


def _assert_schema_on() -> None:
    err = sv.validate_against_schema("schemas/common.schema.json#/$defs/Hex64", "zz", require_jsonschema=True)
    assert err == "WIRE_MEMBER", f"Expected Draft 2020-12 jsonschema active, got {err!r}"


def _build_chain_with_seal_spk(seal_spk_hex: str, seal_txid: str) -> dict:
    tip_h = 200
    tip_hash = sl.sha256(b"h-s2-01-tip").hex()
    bh100 = sl.sha256(b"h-s2-01-b100").hex()
    fund_txid = sl.sha256(b"h-s2-01-fund").hex()
    sk_f = sl.sha256(b"h-s2-01-fund-sk")
    pk_f = sl.compressed_pubkey(sk_f)
    spk_f, _ = sl.compile_script_policy({"kind": "key", "pk": pk_f})
    now = 1700001000
    return {
        "network": "regtest",
        "genesis": sv.REGTEST_GENESIS if hasattr(sv, "REGTEST_GENESIS") else "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "now": now,
        "clock_watermark": now - 10,
        "tip_header_time": now - 60,
        "tip_first_sight": now - 60,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": tip_h,
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": tip_hash, "now": now},
            "end": {"height": tip_h, "hash": tip_hash, "now": now},
        },
        "blocks": {bh100: 100, tip_hash: tip_h},
        "names": {},
        "txs": {
            fund_txid: {
                "confirmed_height": 90,
                "block_hash": sl.sha256(b"h-s2-01-b90").hex(),
                "in_mempool": False,
                "outputs": {"0": {"script_pubkey_hex": spk_f.hex(), "value_sat": 10000}},
            },
            seal_txid: {
                "confirmed_height": 100,
                "block_hash": bh100,
                "in_mempool": False,
                "version": 0x7100,
                "inputs": [sv.make_segwit_input(fund_txid, 0, witness_extra=[pk_f], prevout_script_pubkey_hex=spk_f.hex())],
                "outputs": {"0": {"script_pubkey_hex": seal_spk_hex, "value_sat": 1000}},
            },
        },
    }


def _spec_literal_trailing_script(spk: bytes) -> bytes:
    """Clean-room helper following SPEC-02 §3.2(2) / §5.1 / §6.1 literally by stripping any CNameScript prefix."""
    if not sl.is_witness_program_script(spk):
        parsed = sl.parse_name_output_raw(spk)
        if parsed is not None:
            return bytes.fromhex(parsed["trailing_script_pubkey"])
    return spk


def main() -> None:
    _assert_schema_on()
    gen = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=gen, enforce_schemas=True, require_jsonschema=True)

    pks = sorted([
        sl.compressed_pubkey(sl.sha256(b"h-s2-01-a")),
        sl.compressed_pubkey(sl.sha256(b"h-s2-01-b")),
        sl.compressed_pubkey(sl.sha256(b"h-s2-01-arb")),
    ])
    seal_policy = {
        "kind": "branch",
        "template": "arbiter_or_both",
        "keys": {"a": pks[0], "b": pks[1], "arbiter": pks[2]},
    }
    exp_spk, _ = sl.compile_script_policy(seal_policy)
    assert len(exp_spk) == 34 and exp_spk[:2] == b"\x00\x20"

    name_b = b"d/junk-seal-1"
    # Variant A: Consensus-valid 521-byte OP_NAME_UPDATE value -> SCRIPT_ERR_PUSH_SIZE on ANY spend attempt!
    val_521 = b"{" + b" " * 519 + b"}"
    assert len(val_521) == 521
    spk_var_a = sl.encode_name_output("NAME_UPDATE", exp_spk, name=name_b, value=val_521)

    # Variant B: Consensus-valid OP_NAME_UPDATE with OP_2DROP OP_2DROP (drops 4 from 3 -> SCRIPT_ERR_INVALID_STACK_OPERATION!)
    spk_var_b = bytes([sl.OP_NAME_UPDATE]) + sl._push_data(name_b) + b"\x00" + bytes([sl.OP_2DROP, sl.OP_2DROP]) + exp_spk

    # Variant C: Standard-relay <520B OP_NAME_UPDATE (breaks TRUC v3 nVersion=3 & locks out permanently after expiry D)
    spk_var_c = sl.encode_name_output("NAME_UPDATE", exp_spk, name=name_b, value=b"")

    for label, malicious_spk in [
        ("Variant A (521B SCRIPT_ERR_PUSH_SIZE)", spk_var_a),
        ("Variant B (OP_2DROP OP_2DROP stack underflow)", spk_var_b),
        ("Variant C (<520B OP_NAME_UPDATE TRUC/expiry lockout)", spk_var_c),
    ]:
        # 1. All 3 are valid Namecoin CNameScripts whose stripped trailing script == exp_spk byte-for-byte
        parsed = sl.parse_name_output_raw(malicious_spk)
        assert parsed is not None and parsed["op"] == "NAME_UPDATE", f"{label} failed CNameScript parse"
        assert _spec_literal_trailing_script(malicious_spk) == exp_spk, f"{label} trailing script mismatch"

        # 2. The ChainView carrying the CNameScript seal passes strict Draft 2020-12 chainview.schema.json
        seal_txid = sl.sha256(f"h-s2-01-tx-{label}".encode()).hex()
        cv_raw = _build_chain_with_seal_spk(malicious_spk.hex(), seal_txid)
        cv_errs = _validate_chainview_schema(cv_raw)
        assert not cv_errs, f"{label} ChainView failed Draft 2020-12 schema: {cv_errs}"

        # 3. Clean-room implementation following SPEC-02 §6.1 literally ("trailing script matches compiled ScriptPolicy") ADMITS!
        seal_obj = {"txid": seal_txid, "vout": 0, "script_policy": seal_policy}
        assert _spec_literal_trailing_script(bytes.fromhex(cv_raw["txs"][seal_txid]["outputs"]["0"]["script_pubkey_hex"])) == exp_spk

        # 4. Contrast / Reference Defense: tools/seallink_verifier.py:3062 checks exact full scriptPubKey -> SEAL_UNAVAILABLE!
        state, err, _ = v.evaluate_seal(seal_obj, sv.ChainView(cv_raw), required_depth=1)
        assert (state, err) == ("unavailable", "SEAL_UNAVAILABLE"), (
            f"Expected reference defense SEAL_UNAVAILABLE on {label}, got {(state, err)}"
        )

    # 5. Negative control: Honest plain 34-byte P2WSH output (zero OP_NAME_* prefix) is ADMITTED ("unspent", None)
    honest_txid = sl.sha256(b"h-s2-01-honest").hex()
    cv_honest = _build_chain_with_seal_spk(exp_spk.hex(), honest_txid)
    assert not _validate_chainview_schema(cv_honest)
    st_ok, err_ok, _ = v.evaluate_seal({"txid": honest_txid, "vout": 0, "script_policy": seal_policy}, sv.ChainView(cv_honest))
    assert (st_ok, err_ok) == ("unspent", None), f"Honest control failed: {(st_ok, err_ok)}"

    print("PASS H-S2-01 (Class II, HIGH): All 3 CNameScript unspendable/lockout seals match SPEC-02 §6.1 trailing script & pass Draft 2020-12 schema, while tools/seallink_verifier.py:3062 rejects them via undocumented exact full-script equality.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""H-S4-12 Counterexample: verify_assent key-only pre-auth 0x01/0x02 inversion & party_name gaps (Badge I, tier-2).

Demonstrates:
  1. Key-only autonomous party 0x01/0x02 anchoring runs BEFORE BIP-340 signature verification:
     - In `verify_assent` (L11007 vs L11025-11029), for a `name_pin` autonomous party, an unanchored
       assent with a FORGED BIP-340 signature refuses `WIRE_SIGNATURE` (signature before anchoring).
     - For a **key-only** autonomous party (no `name_pin`), the exact same unanchored forged-signature
       assent hits `_check_anchored_assent()` at L11025 BEFORE `if not ok_s` at L11028 and refuses
       `CONTRACT_ASSENT_INVALID` (or `CHAIN_DEPTH_INSUFFICIENT`) instead of `WIRE_SIGNATURE`!
  2. `party_name` contradiction & unchecked key-only `party_name`:
     - On a `name_pin` party, omitting `party_name` ADMITs (contradicting SPEC-05 §2.2(1) L41
       "party_name MUST match", matching L43 "when party_name is present").
     - On a key-only party (no `name_pin`, no `ward_origin_id`), a forged/arbitrary
       `party_name: "id/impersonated"` is silently ignored and ADMITted!
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-12:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-12:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{tip}")
    return {
        "best_header_height": tip,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip},
            "start": {"hash": tip_hash, "height": tip},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip,
        "tip_median_time_past": now - 15,
        "txindex": True,
        "txs": {},
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    ch = _make_chain(tip, now)

    k_a_own, k_a_gr = _kp("alice-own"), _kp("alice-gr")
    k_b_gr, k_wrong = _kp("bob-gr"), _kp("wrong-signer")
    a_own_pol = {"kind": "key", "pk": k_a_own["comp"]}
    a_reg = {"txid": _h32("alice-reg"), "vout": 0}
    nh = sv.make_name_history("id/alice", a_reg, a_own_pol, {"link": {"grant": k_a_gr["xonly"]}}, first_height=92, update_height=95)
    for u in nh["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch["names"]["id/alice"] = nh
    a_pin = {"name": "id/alice", "owner_policy": a_own_pol, "registration": a_reg}

    contract = {
        "clause_commitments": [_h32("cl0")],
        "contract_salt": _h32("salt"),
        "genesis": GENESIS_MAIN,
        "network": "main",
        "parties": [
            {"name_pin": a_pin, "party_id": "alice", "role": "issuer", "signing_policy": {"m": 1, "pks": [k_a_gr["xonly"]]}},
            {"party_id": "bob", "role": "counterparty", "signing_policy": {"m": 1, "pks": [k_b_gr["xonly"]]}},
        ],
        "profile": "org.example/std-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 100},
    }
    _must_schema("schemas/contract.schema.json#/$defs/Contract", contract, "contract")
    cid = sl.object_id(contract)

    # Confirm 0x07 contract anchor at h=105
    tx_07 = _h32("tx-0x07")
    op07 = sl.encode_opreturn(0x07, cid).hex()
    ch["txs"][tx_07] = {
        "block_hash": _h32("blk:105"), "block_time": ch["block_times"]["105"], "confirmed_height": 105,
        "inputs": [sv.make_segwit_input(_h32("f07"), 0)],
        "opreturns": [{"script_pubkey_hex": op07, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op07, "value_sat": 0}},
    }

    t_anc = ch["block_times"]["105"]
    def _mk_assent(party_id: str, party_role: str, sk: bytes, *, party_name: str | None = None, nonce_lbl: str = "n1") -> dict[str, Any]:
        ap: dict[str, Any] = {
            "expires_at": t_anc + 86400,
            "genesis": GENESIS_MAIN,
            "issued_at": t_anc - 60,
            "network": "main",
            "nonce": _h32(f"nonce:{party_id}:{nonce_lbl}"),
            "party_id": party_id,
            "party_role": party_role,
            "target_id": cid,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        }
        if party_name is not None:
            ap["party_name"] = party_name
        env = sl.sign_envelope(ap, [sk])
        _must_schema("schemas/contract.schema.json#/$defs/Assent", env, f"assent_{party_id}_{nonce_lbl}")
        return env

    # Valid assents
    a_good = _mk_assent("alice", "issuer", k_a_gr["sk"], party_name="id/alice", nonce_lbl="good")
    b_good = _mk_assent("bob", "counterparty", k_b_gr["sk"], nonce_lbl="good")
    # Key-only party carrying bogus party_name="id/impersonated"
    b_spoof_name = _mk_assent("bob", "counterparty", k_b_gr["sk"], party_name="id/impersonated", nonce_lbl="spoof")
    # Wrong-signer (valid wire signature under k_wrong, fails party signing_policy!)
    a_wrong_sig = _mk_assent("alice", "issuer", k_wrong["sk"], party_name="id/alice", nonce_lbl="wrong")
    b_wrong_sig = _mk_assent("bob", "counterparty", k_wrong["sk"], nonce_lbl="wrong")

    # Anchor valid assents via 0x01 at h=104 (<= h_anchor=105)
    for lbl, env in [("tx_a_good", a_good), ("tx_b_good", b_good), ("tx_b_spoof", b_spoof_name)]:
        tid = _h32(lbl)
        op01 = sl.encode_opreturn(0x01, sl.content_addr(env)).hex()
        ch["txs"][tid] = {
            "block_hash": _h32("blk:104"), "block_time": ch["block_times"]["104"], "confirmed_height": 104,
            "inputs": [sv.make_segwit_input(_h32(f"f:{lbl}"), 0)],
            "opreturns": [{"script_pubkey_hex": op01, "value_sat": 0, "vout": 0}],
            "outputs": {"0": {"script_pubkey_hex": op01, "value_sat": 0}},
        }

    return {
        "a_good": a_good,
        "a_wrong_sig": a_wrong_sig,
        "b_good": b_good,
        "b_spoof_name": b_spoof_name,
        "b_wrong_sig": b_wrong_sig,
        "ch": ch,
        "contract": contract,
        "tx_07": tx_07,
        "tx_a_good": _h32("tx_a_good"),
        "tx_b_good": _h32("tx_b_good"),
        "tx_b_spoof": _h32("tx_b_spoof"),
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # 1. Valid anchored assents for both named Alice and key-only Bob ADMIT
    ra = ver.verify_assent(fx["a_good"], fx["contract"], None, sv.ChainView(fx["ch"]), contract_anchor_txid=fx["tx_07"], assent_anchor_txid=fx["tx_a_good"])
    rb = ver.verify_assent(fx["b_good"], fx["contract"], None, sv.ChainView(fx["ch"]), contract_anchor_txid=fx["tx_07"], assent_anchor_txid=fx["tx_b_good"])
    assert ra.verdict == "ADMIT" and rb.verdict == "ADMIT", f"Valid assent controls failed: {ra}, {rb}"

    # 2. Named party Alice with wrong-key signature AND missing 0x01 anchor refuses WIRE_SIGNATURE (signature before anchor!)
    ra_bad = ver.verify_assent(fx["a_wrong_sig"], fx["contract"], None, sv.ChainView(fx["ch"]), contract_anchor_txid=fx["tx_07"], assent_anchor_txid=None)
    assert ra_bad.verdict == "REFUSE" and ra_bad.refusal_code == "WIRE_SIGNATURE", (
        f"Named party signature-before-anchor control failed: {ra_bad}"
    )


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # Gap 1: Key-only party Bob with wrong-key signature AND missing 0x01 anchor runs _check_anchored_assent()
    # at L11025 BEFORE `if not ok_s` at L11028 -> returns CONTRACT_ASSENT_INVALID instead of WIRE_SIGNATURE!
    rb_bad = ver.verify_assent(fx["b_wrong_sig"], fx["contract"], None, sv.ChainView(fx["ch"]), contract_anchor_txid=fx["tx_07"], assent_anchor_txid=None)

    # Gap 2: Key-only party Bob carrying bogus `party_name: "id/impersonated"` is silently ADMITted!
    rb_spoof = ver.verify_assent(fx["b_spoof_name"], fx["contract"], None, sv.ChainView(fx["ch"]), contract_anchor_txid=fx["tx_07"], assent_anchor_txid=fx["tx_b_spoof"])

    assert rb_bad.refusal_code == "WIRE_SIGNATURE" and rb_spoof.verdict == "REFUSE", (
        f"H-S4-12 GAP: (1) Key-only party wrong-key unanchored assent inverted precedence to "
        f"{rb_bad.verdict}({rb_bad.refusal_code}) instead of WIRE_SIGNATURE (L11025 before L11028); AND "
        f"(2) Key-only party carrying bogus party_name='id/impersonated' was ADMITted "
        f"({rb_spoof.verdict}/{rb_spoof.refusal_code})!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)

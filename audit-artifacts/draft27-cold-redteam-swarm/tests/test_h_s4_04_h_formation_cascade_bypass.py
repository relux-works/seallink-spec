#!/usr/bin/env python3
"""H-S4-04 Counterexample: h_formation 4-step cascade bypass & not_before_height == 0 tip fallback (Badge I, tier-1).

Demonstrates TWO live Badge I exploits on unmodified tools/seallink_verifier.py:
  1. Colluding-guardian / pre-funded-seal neutrality bypass + silent invalid-contract_anchor_txid fallback:
     - contract.seal is pre-funded at h_seal = 50.
     - Party A is a named autonomous party whose live link.grant was K_a1 at h = 50, then rotated to
       K_mod at h = 60 (BEFORE contract formation & 0x07 anchoring at h_anchor = 70!).
       (Equivalently, a ward guardian G_2 controlling K_mod activated at h = 60.)
     - verify_contract_assents(..., contract_anchor_txid=tx_0x07) resolves h_formation = 70 and
       correctly REFUSES WIRE_SIGNATURE because Party A controls K_mod at formation!
     - Yet verify_verdict(..., contract_anchor_txid=None) AND verify_verdict(..., contract_anchor_txid=<bogus>)
       AND verify_termination(branch="arbiter") silently fall back to Step 3 (h_seal = 50), where Party A
       did not yet hold K_mod — returning ADMIT for the colluding moderator/arbiter!
  2. Breaching-party H-XM-01 DoS resurrection when not_before_height == 0 on a seal-less unanchored contract:
     - Unanchored contract without seal and schema-valid window.not_before_height = 0 falls through Step 4
       (_resolve_contract_formation_height L17619-17621) to chain.tip_height!
     - After breach, Party A updates live link.grant = K_mod at tip -> verify_verdict returns
       REFUSE(WIRE_SIGNATURE), permanently bricking dispute resolution!
"""
from __future__ import annotations

import copy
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
    return sl.sha256(f"h-s4-04:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-04:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(40, tip + 1):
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


def _name_upd(
    name: str,
    owner_pol: dict[str, Any],
    val_obj: dict[str, Any],
    *,
    txid: str,
    height: int,
    prev_txid: str,
) -> dict[str, Any]:
    spk_b = sl.compile_script_policy(owner_pol)[0]
    return {
        "block_hash": _h32(f"blk:{height}"),
        "confirmed_height": height,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output(
            "NAME_UPDATE", spk_b, name=name.encode("utf-8"), value=sl.jcs_encode(val_obj)
        ).hex(),
        "owner_policy": copy.deepcopy(owner_pol),
        "prev_input": {
            "sighash_bytes": [0x01],
            "txid": prev_txid,
            "vout": 0,
            "witness_policy": copy.deepcopy(owner_pol),
        },
        "txid": txid,
        "vout": 0,
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    ch_d = _make_chain(tip, now)

    k_a_own = _kp("alice-own")
    k_a_gr1 = _kp("alice-gr1")
    k_b_gr = _kp("bob-gr")
    k_mod_collude = _kp("mod-collude")
    k_mod_honest = _kp("mod-honest")
    k_seal_a = _kp("seal-a")
    k_seal_b = _kp("seal-b")
    k_seal_arb = _kp("seal-arb")
    # Ensure canonical branch order a < b for arbiter_or_both
    sa_pk, sb_pk = sorted([k_seal_a["comp"], k_seal_b["comp"]])

    a_own_pol = {"kind": "key", "pk": k_a_own["comp"]}
    a_reg = {"txid": _h32("alice-reg"), "vout": 0}
    u1_tx = _h32("alice-upd1")
    u2_tx = _h32("alice-upd2-h60")

    # Alice starts with link.grant = k_a_gr1 at h=45, then rotates link.grant = k_mod_collude at h=60 (BEFORE contract 0x07 anchor at h=70!)
    a_hist = sv.make_name_history(
        "id/alice", a_reg, a_own_pol, {"link": {"grant": k_a_gr1["xonly"]}},
        first_height=42, update_height=45, update_txid=u1_tx,
    )
    a_hist["updates"].append(
        _name_upd("id/alice", a_own_pol, {"link": {"grant": k_mod_collude["xonly"]}}, txid=u2_tx, height=60, prev_txid=u1_tx)
    )
    for u in a_hist["updates"]:
        u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
    ch_d["names"]["id/alice"] = a_hist
    a_pin = {"name": "id/alice", "owner_policy": a_own_pol, "registration": a_reg}

    # Pre-funded contract.seal at h_seal = 50 (BEFORE h=60 rotation and h=70 contract formation!)
    seal_tx = _h32("prefunded-seal-tx")
    seal_pol = {
        "kind": "branch",
        "keys": {"a": sa_pk, "arbiter": k_seal_arb["comp"], "b": sb_pk},
        "template": "arbiter_or_both",
    }
    ch_d["txs"][seal_tx] = {
        "block_hash": _h32("blk:50"),
        "block_time": ch_d["block_times"]["50"],
        "confirmed_height": 50,
        "inputs": [sv.make_segwit_input(_h32("seal-fund"), 0)],
        "outputs": {"0": {"script_pubkey_hex": _spk_hex(seal_pol), "value_sat": 1000}},
    }

    rules_sha = _h32("mod-rules")
    def _mk_contract(mod_pk: str, *, with_seal: bool, not_before_h: int) -> dict[str, Any]:
        c: dict[str, Any] = {
            "clause_commitments": [_h32("clause-0")],
            "contract_salt": _h32(f"salt:{mod_pk}:{with_seal}:{not_before_h}"),
            "genesis": GENESIS_MAIN,
            "moderation": {"moderator_key": mod_pk, "moderator_kind": "organization", "rules_sha256": rules_sha},
            "network": "main",
            "parties": [
                {
                    "name_pin": a_pin,
                    "party_id": "alice",
                    "role": "issuer",
                    "signing_policy": {"m": 1, "pks": [k_a_gr1["xonly"]]},
                },
                {
                    "party_id": "bob",
                    "role": "counterparty",
                    "signing_policy": {"m": 1, "pks": [k_b_gr["xonly"]]},
                },
            ],
            "profile": "org.example/moderated-v1",
            "type": "seallink-contract/1",
            "window": {"not_before_height": not_before_h},
        }
        if with_seal:
            c["seal"] = {"script_policy": seal_pol, "txid": seal_tx, "vout": 0}
        _must_schema("schemas/contract.schema.json#/$defs/Contract", c, "contract")
        return c

    c_collude = _mk_contract(k_mod_collude["xonly"], with_seal=True, not_before_h=70)
    c_honest = _mk_contract(k_mod_honest["xonly"], with_seal=True, not_before_h=70)

    # Confirm 0x07 contract anchor for c_collude at h_anchor = 70
    tx_0x07 = _h32("c-collude-0x07")
    op07 = sl.encode_opreturn(0x07, sl.object_id(c_collude)).hex()
    ch_d["txs"][tx_0x07] = {
        "block_hash": _h32("blk:70"),
        "block_time": ch_d["block_times"]["70"],
        "confirmed_height": 70,
        "inputs": [sv.make_segwit_input(_h32("0x07-fund"), 0)],
        "opreturns": [{"script_pubkey_hex": op07, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": op07, "value_sat": 0}},
    }

    def _mk_verdict(c_obj: dict[str, Any], mod_sk: bytes) -> dict[str, Any]:
        vp = {
            "contract_id": sl.object_id(c_obj),
            "genesis": GENESIS_MAIN,
            "grant_id": _h32("grant-1"),
            "network": "main",
            "ordinal": 1,
            "request_salted_sha256": _h32("req-hash"),
            "response_salted_sha256": _h32("resp-hash"),
            "rules_sha256": rules_sha,
            "tip_height": tip,
            "type": "seallink-verdict/1",
            "violated_rule": "rule-1",
        }
        env = sl.sign_envelope(vp, [mod_sk])
        _must_schema("schemas/contract.schema.json#/$defs/Verdict", env, "verdict")
        return env

    v_collude = _mk_verdict(c_collude, k_mod_collude["sk"])
    v_honest = _mk_verdict(c_honest, k_mod_honest["sk"])

    # Exploit B: seal-less contract with window.not_before_height = 0; honest moderator k_mod_honest,
    # then breaching party Alice updates her live link.grant = k_mod_honest at h = 115!
    c_sealless_nb0 = _mk_contract(k_mod_honest["xonly"], with_seal=False, not_before_h=0)
    c_sealless_nb70 = _mk_contract(k_mod_honest["xonly"], with_seal=False, not_before_h=70)
    v_sealless_nb0 = _mk_verdict(c_sealless_nb0, k_mod_honest["sk"])
    v_sealless_nb70 = _mk_verdict(c_sealless_nb70, k_mod_honest["sk"])

    ch_dos = copy.deepcopy(ch_d)
    u3_tx = _h32("alice-upd3-dos-h115")
    ch_dos["names"]["id/alice"]["updates"].append(
        _name_upd("id/alice", a_own_pol, {"link": {"grant": k_mod_honest["xonly"]}}, txid=u3_tx, height=115, prev_txid=u2_tx)
    )

    return {
        "c_collude": c_collude,
        "c_honest": c_honest,
        "c_sealless_nb0": c_sealless_nb0,
        "c_sealless_nb70": c_sealless_nb70,
        "ch_d": ch_d,
        "ch_dos": ch_dos,
        "tx_0x07": tx_0x07,
        "v_collude": v_collude,
        "v_honest": v_honest,
        "v_sealless_nb0": v_sealless_nb0,
        "v_sealless_nb70": v_sealless_nb70,
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # 1. Honest moderator (disjoint at both h=50 and h=70) ADMITs
    r_hon = ver.verify_verdict(fx["v_honest"], fx["c_honest"], sv.ChainView(fx["ch_d"]))
    assert r_hon.verdict == "ADMIT", f"Honest moderator control failed: {r_hon}"

    # 2. Colluding moderator IS refused when caller explicitly supplies valid contract_anchor_txid (h=70)
    r_pinned = ver.verify_verdict(
        fx["v_collude"], fx["c_collude"], sv.ChainView(fx["ch_d"]), contract_anchor_txid=fx["tx_0x07"]
    )
    assert r_pinned.verdict == "REFUSE" and r_pinned.refusal_code == "WIRE_SIGNATURE", (
        f"Explicit 0x07 colluding moderator control failed: {r_pinned}"
    )

    # 3. Seal-less contract with not_before_height = 70 > 0 resists post-formation H-XM-01 DoS at h=115
    r_nb70 = ver.verify_verdict(fx["v_sealless_nb70"], fx["c_sealless_nb70"], sv.ChainView(fx["ch_dos"]))
    assert r_nb70.verdict == "ADMIT", f"not_before_height=70 DoS-resistance control failed: {r_nb70}"


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)

    # Gap 1: Omitting contract_anchor_txid (or passing an invalid/bogus one!) silently falls back
    # to Step 3 (pre-funded contract.seal at h_seal=50), ADMITTING colluding party-controlled K_mod!
    r_omit = ver.verify_verdict(fx["v_collude"], fx["c_collude"], sv.ChainView(fx["ch_d"]))
    r_bogus = ver.verify_verdict(
        fx["v_collude"], fx["c_collude"], sv.ChainView(fx["ch_d"]), contract_anchor_txid=_h32("bogus-tx")
    )
    # Gap 2: Schema-valid seal-less contract with not_before_height == 0 falls back to chain.tip_height,
    # allowing breaching party Alice to brick the honest moderator via post-formation link.grant = K_mod!
    r_nb0_dos = ver.verify_verdict(fx["v_sealless_nb0"], fx["c_sealless_nb0"], sv.ChainView(fx["ch_dos"]))

    assert r_omit.verdict == "REFUSE" and r_bogus.verdict == "REFUSE" and r_nb0_dos.verdict == "ADMIT", (
        f"H-S4-04 GAP: (1) Colluding party-controlled moderator ADMITTED via h_seal=50 fallback when "
        f"contract_anchor_txid omitted ({r_omit.verdict}) OR bogus ({r_bogus.verdict}); AND "
        f"(2) Honest moderator on seal-less not_before_height==0 contract BRICKED by post-formation "
        f"breaching-party link.grant rotation ({r_nb0_dos.verdict}/{r_nb0_dos.refusal_code})!"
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

#!/usr/bin/env python3
"""PoC for H-S3-01 (Class I — BLOCKER):
Permanent Unrecoverable Ward Emancipation Bricking via Pre-Trigger
`unknown_unspent_spk` Burn Output or Unspent Childhood `0x0c` (`F-16` vs `SL-ORIG-002`).

Proves against unmodified tools/seallink_verifier.py (with strict Draft 2020-12
JSON Schema validation ENABLED):
  1. Variant A: A single pre-trigger SegWit burn OP_NAME_UPDATE (`unknown_unspent_spk`)
     on B_1 causes a fully valid post-majority dual_party_delayed 0x0c recovery onto
     clean fresh B_rec (with confirmed SIGHASH_ALL subject self-update) to fail closed
     permanently with ORIGIN_STATUS_INCOMPLETE (L6660-6672 -> L7350-7351).
  2. Variant B: An unspent childhood 0x0c target B_2_child (`unknown_unspent_spk`,
     D21-FIX-13) followed by post-majority 0x0c recovery onto clean B_3_adult also
     permanently bricks emancipation with ORIGIN_STATUS_INCOMPLETE (L7297-7312 -> L7350-7351).
  3. Variant C (Asymmetry): Replacing the burn with an unspent legacy P2PKH
     (`unsupported_script`) does NOT set `unknown_pre_trigger_spk`, so post-majority
     0x0c emancipation onto B_rec SUCCEEDS (`capacity == "autonomous"`).
  4. Negative Control: Identical post-majority 0x0c emancipation without any
     pre-trigger `unknown_unspent_spk` succeeds (`capacity == "autonomous"`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    Tier1Verifier,
    make_name_history,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h-s3-01:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-01:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _build_base_ward() -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    maj_unix = btimes["749000"]  # Majority triggers at height 749000
    maj_salt = _h32("maj-salt")

    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kw_o, kadult = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward-init"), _kp("adult")
    k_bs, k_ss, kg1_o = _kp("bseal"), _kp("sseal"), _kp("g1-o")

    ch: dict[str, Any] = {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": _bh(tip_h)},
            "end": {"height": tip_h, "hash": _bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            fund_txid: {
                "block_hash": _bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1_000_000}},
            }
        },
    }

    def w_in(ptx: str = fund_txid, pv: int = 0, ki: dict[str, Any] = fund_k) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        ch["txs"][txid] = {
            "block_hash": _bh(h),
            "block_time": btimes[str(h)],
            "confirmed_height": h,
            "inputs": inputs if inputs is not None else [w_in()],
            "outputs": outs,
        }

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int, extra: list[dict[str, Any]] | None = None, first_only: bool = False) -> dict[str, Any]:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, extra_updates=extra, first_only=first_only, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec
        return rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("ros"), _h32("vac"), _h32("rs")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": {"txid": _h32("g1-fu"), "vout": 0}}
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {
            "intended_name": "id/ward1",
            "intended_owner_policy": kw_o["owner_pol"],
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_unix}),
        },
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_one, "custody_change": q_one, "effect_grant": q_one, "routine_read": q_one},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [{"initial_guardian_commitment": sl.clause_commit(_h32("gsalt"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
        },
        "issuer": iss_role_pin,
        "name_recovery": {
            "arbiter_pk": ka["pk33"],
            "delay_blocks": 144,
            "disposer_pk": kd["pk33"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": vac_pol, "txid": rseal_tx, "vout": 0},
        },
        "network": "main",
        "origin_class": "person",
        "request_sha256": _h32("req"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = _h32("orig-atx")
    add_tx(orig_atx, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": _h32("w-fu"), "vout": 0}
    w_bnd = {
        "binding_mode": "initial",
        "genesis": GENESIS,
        "name": "id/ward1",
        "network": "main",
        "origin_id": oid,
        "owner_policy": kw_o["owner_pol"],
        "registration": w_reg,
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    bind_tx = _h32("bind-tx")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(
        bind_tx,
        748500,
        {},
        inputs=[w_in(bseal_tx, 0, k_bs)],
        opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex(),
    )
    add_name("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    # Post-majority 0x0c recovery target B_rec owned by fresh adult key (disjoint from guardian)
    brec_reg = {"txid": _h32("brec-fu"), "vout": 0}
    brec_obj = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/adult1",
        "network": "main",
        "next_recovery_policy": vac_pol,
        "next_recovery_vout": 1,
        "origin_id": oid,
        "owner_policy": kadult["owner_pol"],
        "registration": brec_reg,
        "seq": 2,
        "supersedes_binding_id": sl.object_id(w_bnd),
        "type": "seallink-name-binding/1",
    }
    add_name("id/adult1", brec_reg, kadult["owner_pol"], {"link": {"origin": oid}}, 749050, 749060)

    rec_tx = _h32("rec-adult-tx")
    ch["txs"][rseal_tx]["outputs"]["0"]["spent_by_txid"] = rec_tx
    add_tx(
        rec_tx,
        749100,  # > 749000 (post-majority!), matures at 749244
        {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": rseal_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opret=sl.encode_opreturn(0x0c, sl.object_id(brec_obj), reg_txid_hex=brec_reg["txid"], reg_vout=0).hex(),
    )

    ob = {
        "majority_salt_hex": maj_salt,
        "name_binding": w_bnd,
        "name_binding_txid": bind_tx,
        "opened_majority_unix": maj_unix,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
        "recovery_bindings": [brec_obj],
    }
    return {
        "ch": ch,
        "ob": ob,
        "iss_pin": iss_pin,
        "oid": oid,
        "w_reg": w_reg,
        "w_bnd": w_bnd,
        "kw_o": kw_o,
        "kadult": kadult,
        "vac_pol": vac_pol,
        "vac_spk": vac_spk,
        "vac_ws": vac_ws,
        "rseal_tx": rseal_tx,
        "btimes": btimes,
        "add_tx": add_tx,
        "add_name": add_name,
    }


def main() -> None:
    base = _build_base_ward()
    v = Tier1Verifier(
        trusted_origin_issuer_pins=[base["iss_pin"]],
        enabled_modules=ALL_OPTIONAL_MODULES,
        enforce_schemas=True,
        require_jsonschema=True,
    )

    # 1. Negative Control: Honest post-majority 0x0c emancipation without pre-trigger burn -> ADMIT autonomous!
    st_ok, err_ok = v.verify_origin_and_status(base["ob"], ChainView(copy.deepcopy(base["ch"])))
    assert err_ok is None and st_ok is not None, (st_ok, err_ok)
    assert st_ok["capacity"] == "autonomous", st_ok
    assert st_ok["binding"]["name"] == "id/adult1", st_ok
    print("[PASS] Negative control: clean post-majority 0x0c emancipation -> autonomous on id/adult1")

    # 2. Variant A (BLOCKER): Hostile guardian burns B_1 pre-trigger (h=748700 < 749000) to unspendable P2WPKH burn SPK
    ch_a = copy.deepcopy(base["ch"])
    burn_spk_hex = "0014" + ("de" * 20)  # Synthetic provably-unspendable native SegWit v0 P2WPKH burn
    b1_upds = ch_a["names"]["id/ward1"]["updates"]
    prev_u = b1_upds[-1]
    burn_txid = _h32("b1-burn-u")
    b1_upds.append({
        "block_hash": _bh(748700),
        "block_time": ch_a["block_times"]["748700"],
        "confirmed_height": 748700,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(burn_spk_hex), name=b"id/ward1", value=b"{}").hex(),
        "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": burn_spk_hex},
        "prev_input": {
            "sighash_bytes": [0x01],
            "txid": prev_u["txid"],
            "vout": prev_u["vout"],
            "witness_policy": base["kw_o"]["owner_pol"],
        },
        "txid": burn_txid,
        "vout": 0,
    })
    st_a, err_a = v.verify_origin_and_status(base["ob"], ChainView(ch_a))
    assert st_a is None and err_a == "ORIGIN_STATUS_INCOMPLETE", (st_a, err_a)
    print(f"[EXPLOIT CONFIRMED — Variant A] Pre-trigger SegWit burn on B_1 permanently bricks post-majority 0x0c emancipation -> {err_a}")

    # 3. Variant B (BLOCKER): Unspent childhood 0x0c target B_2_child (unknown_unspent_spk, D21-FIX-13) bricks adult B_3_adult emancipation
    ch_b = copy.deepcopy(base["ch"])
    child_spk = "0014" + ("ab" * 20)
    b2_child_reg = {"txid": _h32("b2-child-fu"), "vout": 0}
    b2_child_id = _h32("b2-child-cand-id")
    ch_b["names"]["id/child2"] = {
        "registration": b2_child_reg,
        "updates": [{
            "block_hash": _bh(748650),
            "block_time": ch_b["block_times"]["748650"],
            "confirmed_height": 748650,
            "firstupdate_self_funded": True,
            "op": "NAME_FIRSTUPDATE",
            "output_script_hex": sl.encode_name_output(
                "NAME_FIRSTUPDATE",
                bytes.fromhex(child_spk),
                name=b"id/child2",
                rand=b"\x01" * 20,
                value=sl.jcs_encode({"link": {"origin": base["oid"]}}),
            ).hex(),
            "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": child_spk},
            "txid": b2_child_reg["txid"],
            "vout": 0,
        }],
    }
    rec_child_tx = _h32("rec-child-tx")
    rec_adult3_tx = _h32("rec-adult3-tx")
    b3_reg = {"txid": _h32("brec-fu"), "vout": 0}
    b3_obj = {
        "binding_mode": "recovery",
        "genesis": GENESIS,
        "name": "id/adult1",
        "network": "main",
        "next_recovery_policy": base["vac_pol"],
        "next_recovery_vout": 1,
        "origin_id": base["oid"],
        "owner_policy": base["kadult"]["owner_pol"],
        "registration": b3_reg,
        "seq": 3,
        "supersedes_binding_id": b2_child_id,
        "type": "seallink-name-binding/1",
    }
    # Hop 1: childhood 0x0c at 748700 -> matures at 748844 (< 749000 majority!)
    ch_b["txs"][base["rseal_tx"]]["outputs"]["0"]["spent_by_txid"] = rec_child_tx
    ch_b["txs"][rec_child_tx] = {
        "block_hash": _bh(748700),
        "block_time": ch_b["block_times"]["748700"],
        "confirmed_height": 748700,
        "inputs": [{"prev_txid": base["rseal_tx"], "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, base["vac_ws"].hex()]}],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x0c, b2_child_id, reg_txid_hex=b2_child_reg["txid"], reg_vout=0).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": base["vac_spk"], "value_sat": 1000, "spent_by_txid": rec_adult3_tx},
        },
    }
    # Hop 2: post-majority 0x0c at 749100 -> matures at 749244 onto clean B_3_adult (D20-DEC-8: only B_3_adult JSON presented)
    ch_b["txs"][rec_adult3_tx] = {
        "block_hash": _bh(749100),
        "block_time": ch_b["block_times"]["749100"],
        "confirmed_height": 749100,
        "inputs": [{"prev_txid": rec_child_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, base["vac_ws"].hex()]}],
        "outputs": {
            "0": {"script_pubkey_hex": sl.encode_opreturn(0x0c, sl.object_id(b3_obj), reg_txid_hex=b3_reg["txid"], reg_vout=0).hex(), "value_sat": 0},
            "1": {"script_pubkey_hex": base["vac_spk"], "value_sat": 1000},
        },
    }
    ob_b = {**base["ob"], "recovery_bindings": [b3_obj]}
    st_b, err_b = v.verify_origin_and_status(ob_b, ChainView(ch_b))
    assert st_b is None and err_b == "ORIGIN_STATUS_INCOMPLETE", (st_b, err_b)
    print(f"[EXPLOIT CONFIRMED — Variant B] Unspent childhood 0x0c target (D21-FIX-13) permanently bricks adult emancipation -> {err_b}")

    # 4. Variant C (Asymmetry): Unspent legacy P2PKH (unsupported_script) on B_1 does NOT block State-4 emancipation
    ch_c = copy.deepcopy(base["ch"])
    p2pkh_spk = "76a914" + ("cc" * 20) + "88ac"
    b1_upds_c = ch_c["names"]["id/ward1"]["updates"]
    prev_uc = b1_upds_c[-1]
    b1_upds_c.append({
        "block_hash": _bh(748700),
        "block_time": ch_c["block_times"]["748700"],
        "confirmed_height": 748700,
        "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(p2pkh_spk), name=b"id/ward1", value=b"{}").hex(),
        "owner_policy": {"kind": "unsupported_script"},
        "prev_input": {
            "sighash_bytes": [0x01],
            "txid": prev_uc["txid"],
            "vout": prev_uc["vout"],
            "witness_policy": base["kw_o"]["owner_pol"],
        },
        "txid": _h32("b1-p2pkh-u"),
        "vout": 0,
    })
    st_c, err_c = v.verify_origin_and_status(base["ob"], ChainView(ch_c))
    assert err_c is None and st_c is not None and st_c["capacity"] == "autonomous", (st_c, err_c)
    print("[CONFIRMED — Variant C] Legacy P2PKH unsupported_script on B_1 bypasses F-16 -> autonomous (asymmetry vs SegWit unknown_unspent_spk)")
    print("ALL H-S3-01 ASSERTIONS PASSED (Class I — BLOCKER).")


if __name__ == "__main__":
    main()

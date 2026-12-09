#!/usr/bin/env python3
"""PoC for H-S3-10 (Class II — HIGH Multi-Spec Omission + Pass-1/Pass-2 Refusal Precedence Edge):
Approving Guardians' `link.grant` Policy Pubkey Disjointness (`gpol.pks`) Omitted in 3 Specs
(`SPEC-01 §4.2(5)`, `SPEC-06 §4 Step 7b`, `PROFILE-agent-v1 §5(3)`) + Pass-1/Pass-2 Defect.

Empirically proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. Class II (3-Spec Omission): Two guardian slots (Slot 1 = G1 with hashed `link.grant = {"p": H1}`
     for `{m:1, pks:[K1, K_shared]}`, Slot 2 = G2 with hashed `link.grant = {"p": H2}` for
     `{m:1, pks:[K2, K_shared]}`) sign a 2-of-2 ward statement with PAIRWISE-DISJOINT signing keys
     (`sigs = [K1]` and `sigs = [K2]`).
     - A clean-room verifier implementing SPEC-01 §4.2(5) / SPEC-06 §4 Step 7b / PROFILE-agent-v1 §5(3)
       (all of which check ONLY `sigs[].pk` disjointness!) ADMITS!
     - tools/seallink_verifier.py:9325-9329 enforces `gpol.pks` disjointness -> refuses GUARDIAN_INACTIVE!
  2. Negative Control: When G1 and G2 have disjoint `gpol.pks` (`[K1, K1b]` vs `[K2, K2b]`),
     identical 2-of-2 ward statement ADMITS!
  3. Pass-1 / Pass-2 Precedence Bug (L9322-9329): When Slot 1 and Slot 2 share the EXACT SAME
     on-chain inline `link.grant = K_shared`, if Slot 1 presents a mismatched `signatures.policy = K_wrong`,
     resolve_role_policy returns `(None, "WIRE_SIGNATURE")` -> L9325 (`if gpol is not None`) SKIPS
     recording Slot 1's on-chain `link.grant` key `K_shared`, so Pass 2 emits `WIRE_SIGNATURE`
     instead of Pass-1 `GUARDIAN_INACTIVE`!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-10:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-10:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _phash(pol: dict[str, Any]) -> str:
    return sl.sha256(sl.jcs_encode(pol)).hex()


def _build_2slot_ward(g1_link_grant: Any, g2_link_grant: Any, g1_assent_pol: dict[str, Any], g1_assent_sk: str, g2_assent_pol: dict[str, Any], g2_assent_sk: str) -> dict[str, Any]:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}

    fund_k = _kp("funder")
    fund_txid = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kw_o, k_bs, k_ss = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward"), _kp("bs"), _kp("ss")
    kg1_o, kg1_s, kg2_o, kg2_s = _kp("g1-o"), _kp("g1-s"), _kp("g2-o"), _kp("g2-s")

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
                "block_hash": _bh(748000),
                "block_time": btimes["748000"],
                "confirmed_height": 748000,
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

    def add_name(name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int) -> None:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        ch["names"][name] = rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name("id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)

    g1_reg = {"txid": _h32("g1-fu"), "vout": 0}
    g2_reg = {"txid": _h32("g2-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    g2_pin = {"name": "id/g2", "owner_policy": kg2_o["owner_pol"], "registration": g2_reg}
    add_name("id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": g1_link_grant}}, 748000, 748100)
    add_name("id/g2", g2_reg, kg2_o["owner_pol"], {"link": {"grant": g2_link_grant}}, 748000, 748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac1_tx, vac2_tx, rseal_tx = _h32("bs"), _h32("ss"), _h32("ros"), _h32("v1"), _h32("v2"), _h32("rs")
    add_tx(bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(vac1_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(vac2_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    ds1, ds2 = _h32("ds1"), _h32("ds2")
    q_all = {"den": 1, "min": 2, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS,
        "guardian_policy": {
            "appointment_delay_blocks": 144,
            "arbiter_pk": ka["pk33"],
            "challenger_pk": kc["pk33"],
            "disposer_pk": kd["pk33"],
            "quorums": {"contract_assent": q_all, "custody_change": q_all, "effect_grant": q_all, "routine_read": q_all},
            "revision": 1,
            "revision_size": 2,
            "roster_seal": {"script_policy": vac_pol, "txid": ros_tx, "vout": 0},
            "slots": [
                {"initial_guardian_commitment": sl.clause_commit(ds1, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac1_tx, "vout": 0}},
                {"initial_guardian_commitment": sl.clause_commit(ds2, g2_pin), "slot": 2, "vacant_utxo": {"txid": vac2_tx, "vout": 0}},
            ],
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
        "origin_class": "agent",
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
    bind_tx = _h32("bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = bind_tx
    add_tx(bind_tx, 748500, {}, inputs=[w_in(bseal_tx, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name("id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, 748400, 748600)

    grecs, gassents = [], []
    for snum, gpin, gsk, gpol_a, gs_k, vtx in [
        (1, g1_pin, g1_assent_sk, g1_assent_pol, kg1_s, vac1_tx),
        (2, g2_pin, g2_assent_sk, g2_assent_pol, kg2_s, vac2_tx),
    ]:
        act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], gs_k["pk33"])}
        act_spk = sl.compile_script_policy(act_pol)[0].hex()
        grec_p = {
            "activation_mode": "initial",
            "active_policy": act_pol,
            "active_vout": 1,
            "genesis": GENESIS,
            "guardian": gpin,
            "issuer": iss_role_pin,
            "network": "main",
            "origin_id": oid,
            "prev_outpoint": {"txid": vtx, "vout": 0},
            "revision": 1,
            "slot": snum,
            "term": {"mode": "indefinite"},
            "type": "seallink-guardian/1",
        }
        grec_env = sl.sign_envelope(grec_p, [ki_cred["sk"]])
        ga_p = {
            "expires_at": btimes["748700"] + 3600,
            "genesis": GENESIS,
            "issued_at": btimes["748700"] - 60,
            "network": "main",
            "nonce": _h32(f"ga-n-{snum}"),
            "party_id": f"g{snum}",
            "party_name": gpin["name"],
            "party_role": "guardian",
            "target_id": sl.object_id(grec_p),
            "target_type": "seallink-guardian/1",
            "type": "seallink-assent/1",
        }
        ga_env = sl.sign_envelope(ga_p, [gsk], policy_pks=gpol_a["pks"], m=gpol_a["m"])
        atx = _h32(f"act-{snum}")
        ch["txs"][vtx]["outputs"]["0"]["spent_by_txid"] = atx
        add_tx(
            atx,
            748700,
            {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
            inputs=[{"prev_txid": vtx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
            opret=sl.encode_opreturn(0x12, sl.content_addr(grec_env)).hex(),
        )
        grecs.append(grec_env)
        gassents.append(ga_env)

    ob = {
        "guardian_assents": gassents,
        "guardian_records": grecs,
        "initial_guardian_disclosures": {"1": {"salt_hex": ds1}, "2": {"salt_hex": ds2}},
        "name_binding": w_bnd,
        "name_binding_txid": bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }
    return {"ch": ch, "ob": ob, "iss_pin": iss_pin, "oid": oid, "w_reg": w_reg, "kw_o": kw_o, "now": now}


def main() -> None:
    k1, k1b, k2, k2b, k_shared, k_wrong = _kp("k1"), _kp("k1b"), _kp("k2"), _kp("k2b"), _kp("kshared"), _kp("kwrong")

    peer_k = _kp("peer1")
    peer_pin = {"name": "id/peer1", "owner_policy": peer_k["owner_pol"], "registration": {"txid": _h32("peer-fu"), "vout": 0}}

    def _mk_stmt(env_ctx: dict[str, Any], s1_pol: dict[str, Any], s1_sk: str, s2_pol: dict[str, Any], s2_sk: str) -> dict[str, Any]:
        stmt_p = {
            "genesis": GENESIS,
            "guardian_context": {"event_class": "contract_assent", "origin_id": env_ctx["oid"], "revision": 1, "ward_name": "id/ward1"},
            "issuer": {"name": "id/ward1", "owner_policy": env_ctx["kw_o"]["owner_pol"], "registration": env_ctx["w_reg"]},
            "network": "main",
            "not_after": env_ctx["now"] + 3600,
            "not_before": env_ctx["now"] - 60,
            "seq": 1,
            "statement_kind": "identity-link",
            "subject": {"peer": peer_pin, "relation": "contact"},
            "type": "seallink-statement/1",
        }
        d1 = sl.guardian_approval_digest(stmt_p, 1, "id/g1")
        d2 = sl.guardian_approval_digest(stmt_p, 2, "id/g2")
        return {
            "guardian_approvals": [
                {"guardian_name": "id/g1", "revision": 1, "signatures": {"policy": s1_pol, "sigs": [{"pk": sl.xonly_pubkey(s1_sk), "sig": sl.schnorr_sign(d1, s1_sk)}]}, "slot": 1},
                {"guardian_name": "id/g2", "revision": 1, "signatures": {"policy": s2_pol, "sigs": [{"pk": sl.xonly_pubkey(s2_sk), "sig": sl.schnorr_sign(d2, s2_sk)}]}, "slot": 2},
            ],
            "payload": stmt_p,
        }

    # 1. Class II (3-Spec Omission of gpol.pks): Hashed {"p": H} policies share K_shared while signing with disjoint K1 != K2!
    pol_a_ov = {"m": 1, "pks": sorted([k1["xonly"], k_shared["xonly"]])}
    pol_b_ov = {"m": 1, "pks": sorted([k2["xonly"], k_shared["xonly"]])}
    ctx_ov = _build_2slot_ward({"p": _phash(pol_a_ov)}, {"p": _phash(pol_b_ov)}, pol_a_ov, k1["sk"], pol_b_ov, k2["sk"])
    v = Tier1Verifier(trusted_origin_issuer_pins=[ctx_ov["iss_pin"]], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    res_ov = v.verify_statement(_mk_stmt(ctx_ov, pol_a_ov, k1["sk"], pol_b_ov, k2["sk"]), ChainView(ctx_ov["ch"]), origin_bundle=ctx_ov["ob"])
    assert res_ov.verdict == "REFUSE" and res_ov.refusal_code == "GUARDIAN_INACTIVE", res_ov
    print("[CLASS II CONFIRMED] Overlapping hashed gpol.pks (K_shared) with disjoint signers (K1 != K2) -> GUARDIAN_INACTIVE via L9325-9329 (omitted in SPEC-01 §4.2(5), SPEC-06 §4 Step 7b, PROFILE-agent-v1 §5(3)!)")

    # 2. Negative Control: Disjoint hashed gpol.pks -> ADMIT!
    pol_a_ok = {"m": 1, "pks": sorted([k1["xonly"], k1b["xonly"]])}
    pol_b_ok = {"m": 1, "pks": sorted([k2["xonly"], k2b["xonly"]])}
    ctx_ok = _build_2slot_ward({"p": _phash(pol_a_ok)}, {"p": _phash(pol_b_ok)}, pol_a_ok, k1["sk"], pol_b_ok, k2["sk"])
    res_ok = v.verify_statement(_mk_stmt(ctx_ok, pol_a_ok, k1["sk"], pol_b_ok, k2["sk"]), ChainView(ctx_ok["ch"]), origin_bundle=ctx_ok["ob"])
    assert res_ok.verdict == "ADMIT", res_ok
    print("[PASS] Negative control: disjoint hashed gpol.pks -> ADMIT")

    # 3. Pass-1 / Pass-2 Precedence Defect (L9325): Inline shared link.grant = K_shared on BOTH G1 and G2,
    # yet Slot 1 presents wrong signatures.policy = K_wrong -> L9325 skips gpol_pks for Slot 1 -> WIRE_SIGNATURE instead of Pass-1 GUARDIAN_INACTIVE!
    pol_sh = {"m": 1, "pks": [k_shared["xonly"]]}
    pol_wr = {"m": 1, "pks": [k_wrong["xonly"]]}
    ctx_in = _build_2slot_ward(k_shared["xonly"], k_shared["xonly"], pol_sh, k_shared["sk"], pol_sh, k_shared["sk"])
    res_prec = v.verify_statement(_mk_stmt(ctx_in, pol_wr, k_wrong["sk"], pol_sh, k_shared["sk"]), ChainView(ctx_in["ch"]), origin_bundle=ctx_in["ob"])
    assert res_prec.verdict == "REFUSE" and res_prec.refusal_code == "WIRE_SIGNATURE", res_prec
    print("[CONFIRMED — Pass-1/Pass-2 Precedence Edge] Both slots share inline link.grant=K_shared, yet Slot 1 policy mismatch skips L9325 -> emits WIRE_SIGNATURE instead of Pass-1 GUARDIAN_INACTIVE!")
    print("ALL H-S3-10 ASSERTIONS PASSED (Class II — HIGH).")


if __name__ == "__main__":
    main()

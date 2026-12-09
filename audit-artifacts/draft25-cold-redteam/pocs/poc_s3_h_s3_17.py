#!/usr/bin/env python3
"""PoC for H-S3-17 (Class II — MEDIUM Clean-Room Spec Ambiguities):
`0x0c` Path-2 Emancipation `H_self` Ambiguity & `0x13` `B_2.owner_policy` Binding Trap.

Empirically proves against unmodified tools/seallink_verifier.py (strict Draft 2020-12 ON):
  1. Part A (Path-2 `H_self`): Post-majority 0x0c onto fresh B_rec having ONLY `updates[0]`
     (`OP_NAME_FIRSTUPDATE`, `firstupdate_self_funded == True`, zero `OP_NAME_UPDATE`s)
     refuses `GUARDIAN_TRANSFER_PENDING` because `_check_emancipation_handover` L5816
     (`for j in range(1, len(updates))`) mandates an explicit `OP_NAME_UPDATE` (`j >= 1`)!
     Negative Control: Adding 1 explicit `OP_NAME_UPDATE` (`j = 1`) emancipates cleanly -> `autonomous`!
  2. Part B (`0x13` `B_2.owner_policy` binding trap): B_2 rotates pre-offer `P_0 -> P_1`,
     creates `T_offer` under `P_1`, matures `0x13`, then rotates post-maturity `P_1 -> P_2`
     and activates Step 3 under `P_2`.
     - Tier1Verifier L8317 REQUIRES off-chain `B_2.owner_policy == P_1` (the invariant policy
       over `[h_offer, h_13 + D]`), rejecting BOTH `P_0` (`updates[0]`) and `P_2` (live tip)
       with `ORIGIN_BINDING_INVALID`, while returning `effective_binding.owner_policy == P_2`!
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
    sk = sl.deterministic_privkey(f"poc-h-s3-17:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-h-s3-17:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _append_u(upds: list[dict[str, Any]], name: str, prev_pol: dict[str, Any], new_pol: dict[str, Any], new_spk: str, h: int, btimes: dict[str, int], txid: str, *, val: dict[str, Any] | None = None, opreturn_hex: str | None = None) -> None:
    val_b = b"{}" if not val else sl.jcs_encode(val)
    prev = upds[-1]
    u: dict[str, Any] = {
        "block_hash": _bh(h), "block_time": btimes[str(h)], "confirmed_height": h, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(new_spk), name=name.encode(), value=val_b).hex(),
        "owner_policy": new_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": prev["txid"], "vout": prev["vout"], "witness_policy": prev_pol},
        "txid": txid, "vout": 0,
    }
    if opreturn_hex is not None:
        u["opreturn_hex"] = opreturn_hex
    upds.append(u)


def main() -> None:
    tip_h = 750000
    now = 1770000000
    blks = {_bh(h): h for h in range(748000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(748000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund")
    ki_o, ki_cred = _kp("iss-o"), _kp("iss-cred")
    kd, ka, kc, kw_o, kadult, k_bs, k_ss, kg1_o = _kp("disp"), _kp("arb"), _kp("chal"), _kp("ward"), _kp("adult"), _kp("bs"), _kp("ss"), _kp("g1")
    kp0, kp1, kp2 = _kp("b2-p0"), _kp("b2-p1"), _kp("b2-p2")
    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    def _base_ch() -> dict[str, Any]:
        return {
            "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h),
            "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now, "clock_watermark": now - 100,
            "tip_median_time_past": now - 300, "credible_utc_interval": [now - 10, now + 10],
            "best_header_height": tip_h, "in_ibd": False, "txindex": True, "node_reachable": True,
            "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h)}, "end": {"height": tip_h, "hash": _bh(tip_h)}},
            "comparison_peers": [{"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}, {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True}],
            "blocks": blks, "block_times": btimes, "names": {},
            "txs": {ftx: {"block_hash": _bh(748000), "block_time": btimes["748000"], "confirmed_height": 748000, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1_000_000}}}},
        }

    def w_in(ptx: str = ftx, pv: int = 0, ki: dict[str, Any] = fk) -> dict[str, Any]:
        return make_segwit_input(ptx, pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])

    def add_tx(c: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], inputs: list[dict[str, Any]] | None = None, opret: str | None = None, version: int | None = None) -> None:
        outs = copy.deepcopy(outputs)
        if opret is not None and "0" not in outs:
            outs["0"] = {"script_pubkey_hex": opret, "value_sat": 0}
        tx: dict[str, Any] = {"block_hash": _bh(h), "block_time": btimes[str(h)], "confirmed_height": h, "inputs": inputs if inputs is not None else [w_in()], "outputs": outs}
        if version is not None:
            tx["version"] = version
        c["txs"][txid] = tx

    def add_name(c: dict[str, Any], name: str, reg: dict[str, Any], pol: dict[str, Any], val: dict[str, Any], fh: int, uh: int, *, first_only: bool = False) -> dict[str, Any]:
        rec = make_name_history(name, reg, pol, val, first_height=fh, update_height=uh, first_only=first_only, firstupdate_self_funded=True)
        for u in rec["updates"]:
            u["block_hash"] = _bh(u["confirmed_height"])
            u["block_time"] = btimes[str(u["confirmed_height"])]
        c["names"][name] = rec
        return rec

    iss_reg = {"txid": _h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    v = Tier1Verifier(trusted_origin_issuer_pins=[iss_pin], enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # --- Part A: Post-majority 0x0c target with ONLY self-funded FIRSTUPDATE (zero NAME_UPDATE) ---
    ch_a = _base_ch()
    add_name(ch_a, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)
    maj_unix, maj_salt = btimes["749000"], _h32("ms")
    bs, ss, ros, vac, rs = _h32("bs-a"), _h32("ss-a"), _h32("ros-a"), _h32("vac-a"), _h32("rs-a")
    add_tx(ch_a, bs, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch_a, ss, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    for t in (ros, vac, rs):
        add_tx(ch_a, t, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    q1 = {"den": 1, "min": 1, "num": 1}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": {"txid": _h32("g1-fu"), "vout": 0}}
    op_a = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs, "vout": 0},
        "claims": {"intended_name": "id/w1", "intended_owner_policy": kw_o["owner_pol"], "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_unix})},
        "genesis": GENESIS,
        "guardian_policy": {"appointment_delay_blocks": 144, "arbiter_pk": ka["pk33"], "challenger_pk": kc["pk33"], "disposer_pk": kd["pk33"], "quorums": {"contract_assent": q1, "custody_change": q1, "effect_grant": q1, "routine_read": q1}, "revision": 1, "revision_size": 1, "roster_seal": {"script_policy": vac_pol, "txid": ros, "vout": 0}, "slots": [{"initial_guardian_commitment": sl.clause_commit(_h32("ds"), g1_pin), "slot": 1, "vacant_utxo": {"txid": vac, "vout": 0}}]},
        "issuer": iss_role_pin,
        "name_recovery": {"arbiter_pk": ka["pk33"], "delay_blocks": 144, "disposer_pk": kd["pk33"], "mode": "dual_party_delayed", "recovery_seal": {"script_policy": vac_pol, "txid": rs, "vout": 0}},
        "network": "main", "origin_class": "person", "request_sha256": _h32("req-a"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss, "vout": 0}, "subject_initial_key": kw_o["xonly"], "type": "seallink-origin/1",
    }
    oe_a = sl.sign_envelope(op_a, [ki_cred["sk"]])
    oid_a = sl.object_id(op_a)
    oatx_a = _h32("oatx-a")
    add_tx(ch_a, oatx_a, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(oe_a)).hex())
    w_reg = {"txid": _h32("w1-fu"), "vout": 0}
    w_bnd = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/w1", "network": "main", "origin_id": oid_a, "owner_policy": kw_o["owner_pol"], "registration": w_reg, "seq": 1, "type": "seallink-name-binding/1"}
    btx_a = _h32("btx-a")
    ch_a["txs"][bs]["outputs"]["0"]["spent_by_txid"] = btx_a
    add_tx(ch_a, btx_a, 748500, {}, inputs=[w_in(bs, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch_a, "id/w1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid_a}}, 748400, 748600)

    brec_reg = {"txid": _h32("brec-fu"), "vout": 0}
    brec_obj = {"binding_mode": "recovery", "genesis": GENESIS, "name": "id/adult-fu", "network": "main", "next_recovery_policy": vac_pol, "next_recovery_vout": 1, "origin_id": oid_a, "owner_policy": kadult["owner_pol"], "registration": brec_reg, "seq": 2, "supersedes_binding_id": sl.object_id(w_bnd), "type": "seallink-name-binding/1"}
    # ONLY updates[0] (first_only=True, firstupdate_self_funded=True!)
    add_name(ch_a, "id/adult-fu", brec_reg, kadult["owner_pol"], {"link": {"origin": oid_a}}, 749050, 749050, first_only=True)
    rec_tx_a = _h32("rec-a")
    ch_a["txs"][rs]["outputs"]["0"]["spent_by_txid"] = rec_tx_a
    add_tx(ch_a, rec_tx_a, 749100, {"1": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}, inputs=[{"prev_txid": rs, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}], opret=sl.encode_opreturn(0x0c, sl.object_id(brec_obj), reg_txid_hex=brec_reg["txid"], reg_vout=0).hex())
    ob_a = {"majority_salt_hex": maj_salt, "name_binding": w_bnd, "name_binding_txid": btx_a, "opened_majority_unix": maj_unix, "origin": oe_a, "origin_anchor_txid": oatx_a, "recovery_bindings": [brec_obj]}

    assert v.verify_origin_and_status(ob_a, ChainView(ch_a)) == (None, "GUARDIAN_TRANSFER_PENDING")
    # Negative Control Part A: Adding 1 explicit OP_NAME_UPDATE (j=1) -> autonomous!
    ch_a2 = copy.deepcopy(ch_a)
    _append_u(ch_a2["names"]["id/adult-fu"]["updates"], "id/adult-fu", kadult["owner_pol"], kadult["owner_pol"], kadult["p2wpkh_spk"], 749060, btimes, _h32("adult-u1"), val={"link": {"origin": oid_a}})
    st_a2, err_a2 = v.verify_origin_and_status(ob_a, ChainView(ch_a2))
    assert err_a2 is None and st_a2 is not None and st_a2["capacity"] == "autonomous", (st_a2, err_a2)
    print("[CLASS II — Part A] Path-2 0x0c with self-funded FIRSTUPDATE only refuses GUARDIAN_TRANSFER_PENDING (L5816 mandates explicit j>=1 OP_NAME_UPDATE — unspecified in SPEC-04 §5.1)!")

    # --- Part B: 0x13 B_2 with pre-offer rotation P_0->P_1 AND post-maturity rotation P_1->P_2 ---
    ch_b = _base_ch()
    add_name(ch_b, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, 748000, 748100)
    bs_b, ss_b = _h32("bs-b"), _h32("ss-b")
    add_tx(ch_b, bs_b, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch_b, ss_b, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    op_b = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bs_b, "vout": 0},
        "claims": {"intended_name": "id/b1", "intended_owner_policy": kw_o["owner_pol"]},
        "genesis": GENESIS, "issuer": iss_role_pin, "name_recovery": {"mode": "none"},
        "network": "main", "origin_class": "person", "request_sha256": _h32("req-b"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": ss_b, "vout": 0},
        "subject_initial_key": kw_o["xonly"], "type": "seallink-origin/1",
    }
    oe_b = sl.sign_envelope(op_b, [ki_cred["sk"]])
    oid_b = sl.object_id(op_b)
    oatx_b = _h32("oatx-b")
    add_tx(ch_b, oatx_b, 748300, {}, opret=sl.encode_opreturn(0x09, sl.content_addr(oe_b)).hex())
    b1_reg = {"txid": _h32("b1b-fu"), "vout": 0}
    b1_obj = {"binding_mode": "initial", "genesis": GENESIS, "name": "id/b1", "network": "main", "origin_id": oid_b, "owner_policy": kw_o["owner_pol"], "registration": b1_reg, "seq": 1, "type": "seallink-name-binding/1"}
    btx_b = _h32("btx-b")
    ch_b["txs"][bs_b]["outputs"]["0"]["spent_by_txid"] = btx_b
    add_tx(ch_b, btx_b, 748500, {}, inputs=[w_in(bs_b, 0, k_bs)], opret=sl.encode_opreturn(0x0c, sl.object_id(b1_obj), reg_txid_hex=b1_reg["txid"], reg_vout=0).hex())
    b1_rec = add_name(ch_b, "id/b1", b1_reg, kw_o["owner_pol"], {"link": {"origin": oid_b}}, 748400, 748600)

    # B_2: FIRSTUPDATE under P_0 (748700) -> pre-offer rotate P_0->P_1 (748800) -> T_offer under P_1 (748900) -> post-maturity rotate P_1->P_2 (749150) -> Step-3 under P_2 (749160)
    b2_reg = {"txid": _h32("b2b-fu"), "vout": 0}
    b2_rec = add_name(ch_b, "id/b2", b2_reg, kp0["owner_pol"], {}, 748700, 748700, first_only=True)
    rot01_tx, off_tx = _h32("rot01"), _h32("off-p1")
    _append_u(b2_rec["updates"], "id/b2", kp0["owner_pol"], kp1["owner_pol"], kp1["p2wpkh_spk"], 748800, btimes, rot01_tx)
    _append_u(b2_rec["updates"], "id/b2", kp1["owner_pol"], kp1["owner_pol"], kp1["p2wpkh_spk"], 748900, btimes, off_tx)
    add_tx(ch_b, off_tx, 748900, {"1": {"script_pubkey_hex": kp1["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_in(rot01_tx, 0, kp1)], version=0x7100)
    _append_u(b2_rec["updates"], "id/b2", kp1["owner_pol"], kp2["owner_pol"], kp2["p2wpkh_spk"], 749150, btimes, _h32("rot12"))
    _append_u(b2_rec["updates"], "id/b2", kp2["owner_pol"], kp2["owner_pol"], kp2["p2wpkh_spk"], 749160, btimes, _h32("s3-p2"), val={"link": {"origin": oid_b}})

    def _mk_b2_and_run(claimed_pol: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
        ch_t = copy.deepcopy(ch_b)
        b2_obj = {
            "binding_mode": "voluntary", "consent_outpoint": {"txid": off_tx, "vout": 1}, "delay_blocks": 144,
            "genesis": GENESIS, "name": "id/b2", "network": "main", "origin_id": oid_b, "owner_policy": claimed_pol,
            "registration": b2_reg, "seq": 2, "supersedes_binding_id": sl.object_id(b1_obj), "type": "seallink-name-binding/1",
        }
        tx13 = _h32(f"tx13-{claimed_pol['pk']}")
        f13 = sl.encode_opreturn(0x13, sl.object_id(b2_obj), b2_reg_txid_hex=b2_reg["txid"], b2_reg_vout=0, delay_blocks=144).hex()
        p_b1 = ch_t["names"]["id/b1"]["updates"][-1]["txid"]
        _append_u(ch_t["names"]["id/b1"]["updates"], "id/b1", kw_o["owner_pol"], kw_o["owner_pol"], kw_o["p2wpkh_spk"], 749000, btimes, tx13, opreturn_hex=f13)
        add_tx(ch_t, tx13, 749000, {}, inputs=[w_in(p_b1, 0, kw_o), w_in(off_tx, 1, kp1)], opret=f13, version=0x7100)
        ob_t = {"name_binding": b1_obj, "name_binding_txid": btx_b, "origin": oe_b, "origin_anchor_txid": oatx_b, "voluntary_rebind_bindings": [b2_obj]}
        return v.verify_origin_and_status(ob_t, ChainView(ch_t))

    # P_0 (updates[0]) -> ORIGIN_BINDING_INVALID; P_2 (live tip) -> ORIGIN_BINDING_INVALID; P_1 (consent_utxo) -> ADMIT with effective_binding == P_2!
    assert _mk_b2_and_run(kp0["owner_pol"]) == (None, "ORIGIN_BINDING_INVALID")
    assert _mk_b2_and_run(kp2["owner_pol"]) == (None, "ORIGIN_BINDING_INVALID")
    st_p1, err_p1 = _mk_b2_and_run(kp1["owner_pol"])
    assert err_p1 is None and st_p1 is not None, (st_p1, err_p1)
    assert st_p1["binding"]["owner_policy"] == kp1["owner_pol"] and st_p1["effective_binding"]["owner_policy"] == kp2["owner_pol"]
    print("[CLASS II — Part B] 0x13 B_2.owner_policy MUST match consent_utxo P_1 (L8317; rejecting both updates[0] P_0 and live tip P_2 with ORIGIN_BINDING_INVALID) while effective_binding tracks live P_2 (undocumented in SPEC-04 §6.1(2))!")
    print("ALL H-S3-17 ASSERTIONS PASSED (Class II — MEDIUM).")


if __name__ == "__main__":
    main()

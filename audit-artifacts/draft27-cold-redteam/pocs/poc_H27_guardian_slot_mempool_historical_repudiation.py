#!/usr/bin/env python3
"""PoC for H-27 [HIGH — Class I (mempool observed_height == tip_height off-by-one) + Class II (SPEC-04 §3.3(4) missing confirmed h_confirmed > limit_h rule)]:
1. Class I Exploit (Historical Ward Contract Repudiation & Stateful-vs-Cold Split-Brain):
   At block h_anchor = 749000, guardian G_1 approves a ward contract anchored via 0x07
   (0x01 assent at 749000). While tip_height == 749000 (block 749000 is ALREADY confirmed;
   any mempool tx can mathematically ONLY confirm at >= 749001!), G_1 broadcasts a mempool
   halt tx_halt. Stateful Verifier V1 observes tx_halt at tip = 749000 and persists
   guardian_slot closure (origin_id, A_1) with observed_height = 749000 (L10130/L10155).
   tx_halt is then evicted (never confirms; A_1 remains unspent on chain at tip = 749050).
   When verifying the confirmed block-749000 historical ward contract (at_height = 749000):
     - Cold Verifier V2 (empty journal): ADMIT!
     - Stateful Verifier V1 (L10181 `scl_h <= limit_h`: 749000 <= 749000): REFUSE GUARDIAN_INACTIVE!
   Identically, a 0x0f Rev 2 retain_active with eff_h == 749000 permanently burns Slot 1
   (contested_burned) on Stateful V1 while keeping Slot 1 active on Cold V2!

2. Class II Verification (Confirmed tx_halt at h_confirmed = 749001 > 749000):
   Confirms tools/ L10109 spend-first check rescues confirmed h_confirmed = 749001 > 749000
   (ADMIT even with observed_height = 749000 in journal), whereas SPEC-04 §3.3(4) L104
   omits spend-first / h_confirmed > limit_h supersession (present only in §3.5(2) L157).

Spec citations:
  - spec/SPEC-04-origin-and-guardianship.md §3.3(4) (L104) vs §3.5(2) (L157)
  - spec/SPEC-05-contracts-and-credentials.md §2.2 (L45)
Impl citations:
  - tools/seallink_verifier.py L10109-10110, L10124-10135, L10177-10186
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SIG_HEX = "300602010102010101"


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-h27:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def h32(label: str) -> str:
    return sl.sha256(f"poc-h27:{label}".encode("utf-8")).hex()


def bh(h: int) -> str:
    return h32(f"blk-{h}")


def make_chain(tip_h: int = 749050, now: int = 1770000000) -> dict[str, Any]:
    blks = {bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = kp("funder")
    ftx = h32("fund-tx")
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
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
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": ftx,
        "_fund_k": fk,
    }


def w_in(ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, key_info: dict[str, Any] | None = None) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def add_tx(ch: dict[str, Any], txid: str, h: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [w_in(ch)],
        "outputs": outs,
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert sv.jsonschema_available() is True, "strict Draft 2020-12 jsonschema must be enabled"
    h_anchor = 749000
    now_tip150 = 1770000000
    ch = make_chain(tip_h=749050, now=now_tip150)

    ki_o, ki_cred = kp("iss-o"), kp("iss-cred")
    kw_o, kg1_o, kg1_gr, kg1_s, kp2_o, kp2_gr = kp("ward-o"), kp("g1-o"), kp("g1-gr"), kp("g1-s"), kp("p2-o"), kp("p2-gr")
    kd, ka, kc, k_bs, k_ss = kp("disp"), kp("arb"), kp("chal"), kp("bseal"), kp("sseal")

    iss_reg = {"txid": h32("iss-fu"), "vout": 0}
    iss_pin = {"name": "id/reg", "registration": iss_reg}
    iss_role_pin = {"name": "id/reg", "owner_policy": ki_o["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [ki_cred["xonly"]]}}
    add_name(ch, "id/reg", iss_reg, ki_o["owner_pol"], {"link": {"cred": ki_cred["xonly"]}}, first_h=748000, upd_h=748100)

    g1_reg = {"txid": h32("g1-fu"), "vout": 0}
    g1_pin = {"name": "id/g1", "owner_policy": kg1_o["owner_pol"], "registration": g1_reg}
    add_name(ch, "id/g1", g1_reg, kg1_o["owner_pol"], {"link": {"grant": kg1_gr["xonly"]}}, first_h=748000, upd_h=748100)

    p2_reg = {"txid": h32("p2-fu"), "vout": 0}
    p2_pin = {"name": "id/bob", "owner_policy": kp2_o["owner_pol"], "registration": p2_reg}
    add_name(ch, "id/bob", p2_reg, kp2_o["owner_pol"], {"link": {"grant": kp2_gr["xonly"]}}, first_h=748000, upd_h=748100)

    vac_pol = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], ka["pk33"])}
    vac_spk_b, vac_ws = sl.compile_script_policy(vac_pol)
    assert vac_ws is not None
    vac_spk = vac_spk_b.hex()

    bseal_tx, sseal_tx, ros_tx, vac_tx, rseal_tx = h32("bseal"), h32("sseal"), h32("ros"), h32("vac"), h32("rseal")
    add_tx(ch, bseal_tx, 748200, {"0": {"script_pubkey_hex": k_bs["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, sseal_tx, 748200, {"0": {"script_pubkey_hex": k_ss["p2wpkh_spk"], "value_sat": 1000}})
    add_tx(ch, ros_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, vac_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})
    add_tx(ch, rseal_tx, 748200, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}})

    disc_salt = h32("g1-disc")
    q_one = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["owner_pol"], "txid": bseal_tx, "vout": 0},
        "claims": {"intended_name": "id/ward1", "intended_owner_policy": kw_o["owner_pol"]},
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
            "slots": [{"initial_guardian_commitment": sl.clause_commit(disc_salt, g1_pin), "slot": 1, "vacant_utxo": {"txid": vac_tx, "vout": 0}}],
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
        "request_sha256": h32("req-w"),
        "status_seal": {"script_policy": k_ss["owner_pol"], "txid": sseal_tx, "vout": 0},
        "subject_initial_key": kw_o["xonly"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [ki_cred["sk"]])
    oid = sl.object_id(orig_p)
    orig_atx = h32("orig-atx")
    add_tx(ch, orig_atx, 748300, {}, opreturn_hex=sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex())

    w_reg = {"txid": h32("w-fu"), "vout": 0}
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
    w_bind_tx = h32("w-bind")
    ch["txs"][bseal_tx]["outputs"]["0"]["spent_by_txid"] = w_bind_tx
    add_tx(ch, w_bind_tx, 748500, {}, inputs=[w_in(ch, bseal_tx, 0, key_info=k_bs)], opreturn_hex=sl.encode_opreturn(0x0c, sl.object_id(w_bnd), reg_txid_hex=w_reg["txid"], reg_vout=0).hex())
    add_name(ch, "id/ward1", w_reg, kw_o["owner_pol"], {"link": {"origin": oid}}, first_h=748400, upd_h=748600)

    # Activate G_1 on Slot 1 at h=748700
    act_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(kd["pk33"], kg1_s["pk33"])}
    act_spk_b, act_ws = sl.compile_script_policy(act_pol)
    assert act_ws is not None
    act_spk = act_spk_b.hex()
    g1_rec_p = {
        "activation_mode": "initial",
        "active_policy": act_pol,
        "active_vout": 1,
        "genesis": GENESIS,
        "guardian": g1_pin,
        "issuer": iss_role_pin,
        "network": "main",
        "origin_id": oid,
        "prev_outpoint": {"txid": vac_tx, "vout": 0},
        "revision": 1,
        "slot": 1,
        "term": {"mode": "indefinite"},
        "type": "seallink-guardian/1",
    }
    g1_rec_env = sl.sign_envelope(g1_rec_p, [ki_cred["sk"]])
    g1_id = sl.object_id(g1_rec_p)
    g1_as_p = {
        "expires_at": ch["block_times"]["748700"] + 3600,
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["748700"] - 60,
        "network": "main",
        "nonce": h32("g1-in-assent"),
        "party_id": "g1",
        "party_name": "id/g1",
        "party_role": "guardian",
        "target_id": g1_id,
        "target_type": "seallink-guardian/1",
        "type": "seallink-assent/1",
    }
    g1_as_env = sl.sign_envelope(g1_as_p, [kg1_gr["sk"]])
    act_tx = h32("g1-act-tx")
    ch["txs"][vac_tx]["outputs"]["0"]["spent_by_txid"] = act_tx
    add_tx(
        ch, act_tx, 748700,
        {"1": {"script_pubkey_hex": act_spk, "value_sat": 1000}},
        inputs=[{"prev_txid": vac_tx, "prev_vout": 0, "script_sig_hex": "", "witness": ["", SIG_HEX, SIG_HEX, vac_ws.hex()]}],
        opreturn_hex=sl.encode_opreturn(0x12, sl.content_addr(g1_rec_env)).hex(),
    )
    ga_anc_tx = h32("g1-as-0x01")
    add_tx(ch, ga_anc_tx, 748700, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(g1_as_env)).hex())

    ob = {
        "guardian_assent_anchors": {g1_id: ga_anc_tx},
        "guardian_assents": [g1_as_env],
        "guardian_records": [g1_rec_env],
        "initial_guardian_disclosures": {"1": {"salt_hex": disc_salt}},
        "name_binding": w_bnd,
        "name_binding_txid": w_bind_tx,
        "origin": orig_env,
        "origin_anchor_txid": orig_atx,
    }

    # Build a ward contract anchored via 0x07 at h_anchor = 749000 with 0x01 assents at 749000
    t_anc = ch["block_times"][str(h_anchor)]
    clause_c = sl.clause_commit(h32("c-salt"), {"text": "ward agreement"})
    contract = {
        "clause_commitments": [clause_c],
        "contract_salt": h32("c-salt-top"),
        "genesis": GENESIS,
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/ward1", "owner_policy": kw_o["owner_pol"], "registration": w_reg}, "party_id": "ward", "role": "client", "ward_origin_id": oid},
            {"name_pin": p2_pin, "party_id": "bob", "role": "provider", "signing_policy": {"m": 1, "pks": [kp2_gr["xonly"]]}},
        ],
        "profile": "general/v1",
        "type": "seallink-contract/1",
        "window": {"not_after_height": 749500, "not_before_height": 748900},
    }
    cid = sl.object_id(contract)
    c_anc_tx = h32("c-0x07")
    add_tx(ch, c_anc_tx, h_anchor, {}, opreturn_hex=sl.encode_opreturn(0x07, cid).hex())

    ward_as_p = {
        "expires_at": t_anc + 3600,
        "genesis": GENESIS,
        "guardian_context": {"event_class": "contract_assent", "origin_id": oid, "revision": 1, "ward_name": "id/ward1"},
        "issued_at": t_anc - 60,
        "network": "main",
        "nonce": h32("ward-as-n"),
        "party_id": "ward",
        "party_name": "id/ward1",
        "party_role": "client",
        "target_id": cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    ward_as_env = sl.sign_guardian_envelope(
        ward_as_p, [{"guardian_name": "id/g1", "revision": 1, "signers": [kg1_gr["sk"]], "slot": 1}]
    )
    bob_as_p = {
        "expires_at": t_anc + 3600,
        "genesis": GENESIS,
        "issued_at": t_anc - 60,
        "network": "main",
        "nonce": h32("bob-as-n"),
        "party_id": "bob",
        "party_name": "id/bob",
        "party_role": "provider",
        "target_id": cid,
        "target_type": "seallink-contract/1",
        "type": "seallink-assent/1",
    }
    bob_as_env = sl.sign_envelope(bob_as_p, [kp2_gr["sk"]])

    w_as_tx, b_as_tx = h32("w-as-0x01"), h32("b-as-0x01")
    add_tx(ch, w_as_tx, h_anchor, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(ward_as_env)).hex())
    add_tx(ch, b_as_tx, h_anchor, {}, opreturn_hex=sl.encode_opreturn(0x01, sl.content_addr(bob_as_env)).hex())
    as_anchors = {"bob": b_as_tx, "ward": w_as_tx}

    v = sv.Tier1Verifier(operator_min_depth=6, trusted_origin_issuer_pins=[iss_pin], enabled_modules=sv.ALL_OPTIONAL_MODULES)

    # ------------------------------------------------------------------
    # STEP 1 (Natural mempool observation at tip == h_anchor == 749000):
    # While tip_height == 749000 (block 749000 ALREADY confirmed!), G_1 broadcasts
    # a mempool halt tx_halt (earliest possible confirmation is block 749001!).
    # Stateful Verifier V1 observes tx_halt at tip = 749000 -> writes durable
    # guardian_slot closure with observed_height = 749000 (L10130)!
    # ------------------------------------------------------------------
    ch_mem = make_chain(tip_h=h_anchor, now=ch["block_times"][str(h_anchor)] + 300)
    ch_mem["names"] = copy.deepcopy(ch["names"])
    ch_mem["txs"] = copy.deepcopy(ch["txs"])
    halt_tx = h32("g1-mempool-halt")
    halt_inp = [{"prev_txid": act_tx, "prev_vout": 1, "script_sig_hex": "", "witness": ["", SIG_HEX, act_ws.hex()]}]
    ch_mem["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
    ch_mem["txs"][halt_tx] = {"in_mempool": True, "inputs": halt_inp, "outputs": {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}}

    j_stateful = sv.FencedJournal(h32("j-stateful"), chain_scope=("main", GENESIS))
    st_mem, err_mem = v.verify_origin_and_status(ob, clean_ch(ch_mem), journal=j_stateful)
    assert err_mem is None and st_mem is not None and st_mem["slots"][1]["state"] == "halted", (st_mem, err_mem)
    slot_subj = {"origin_id": oid, "outpoint": {"txid": act_tx, "vout": 1}, "subject_kind": "guardian_slot"}
    cl = j_stateful.lookup_closure(slot_subj)
    assert cl is not None and cl["observed_height"] == h_anchor, cl

    # ------------------------------------------------------------------
    # POSITIVE EXPLOIT (Class I): tx_halt is evicted from mempool (A_1 unspent at tip=749050).
    # Verify confirmed block-749000 ward contract at tip=749050:
    #   - Cold verifier (empty journal): ADMIT!
    #   - Stateful verifier V1 (j_stateful): REFUSE GUARDIAN_INACTIVE (retroactive repudiation!)
    # ------------------------------------------------------------------
    res_cold = v.verify_contract_assents(
        contract, [ward_as_env, bob_as_env], ob, clean_ch(ch),
        contract_anchor_txid=c_anc_tx, assent_anchors=as_anchors, journal=None,
    )
    assert res_cold.verdict == "ADMIT", res_cold

    res_stateful = v.verify_contract_assents(
        contract, [ward_as_env, bob_as_env], ob, clean_ch(ch),
        contract_anchor_txid=c_anc_tx, assent_anchors=as_anchors, journal=j_stateful,
    )
    assert res_stateful.verdict == "REFUSE" and res_stateful.refusal_code == "GUARDIAN_INACTIVE", res_stateful
    print(f"PASS [Class-I exploit]: Evicted mempool halt observed at tip==h_anchor ({h_anchor}) splits historical block-{h_anchor} ward contract -> Stateful={res_stateful.refusal_code} vs Cold={res_cold.verdict}!")

    # ------------------------------------------------------------------
    # NEGATIVE CONTROL 1: If observed_height were recorded as tip_height + 1 (749001,
    # earliest possible block for a mempool tx at tip=749000), stateful verifier ADMITS!
    # ------------------------------------------------------------------
    j_fixed = sv.FencedJournal(h32("j-fixed"), chain_scope=("main", GENESIS))
    j_fixed.record_closure(slot_subj, "SEAL_SPENT", observed_at=now_tip150, observed_height=h_anchor + 1, spend_txid=halt_tx)
    res_fixed = v.verify_contract_assents(
        contract, [ward_as_env, bob_as_env], ob, clean_ch(ch),
        contract_anchor_txid=c_anc_tx, assent_anchors=as_anchors, journal=j_fixed,
    )
    assert res_fixed.verdict == "ADMIT", res_fixed
    print(f"PASS [negative-control-1]: Closure with observed_height=h_anchor+1 ({h_anchor+1}) properly ADMITS historical block-{h_anchor} contract")

    # ------------------------------------------------------------------
    # CLASS II CHECK: If tx_halt DOES confirm at h_confirmed = 749001 > 749000,
    # tools/ L10109 spend-first check returns ADMIT even with j_stateful (observed_height=749000),
    # whereas SPEC-04 §3.3(4) L104 omits spend-first / h_confirmed > limit_h supersession!
    # ------------------------------------------------------------------
    ch_conf101 = copy.deepcopy(ch)
    ch_conf101["txs"][act_tx]["outputs"]["1"]["spent_by_txid"] = halt_tx
    add_tx(ch_conf101, halt_tx, h_anchor + 1, {"0": {"script_pubkey_hex": vac_spk, "value_sat": 1000}}, inputs=halt_inp)
    res_conf101 = v.verify_contract_assents(
        contract, [ward_as_env, bob_as_env], ob, clean_ch(ch_conf101),
        contract_anchor_txid=c_anc_tx, assent_anchors=as_anchors, journal=j_stateful,
    )
    assert res_conf101.verdict == "ADMIT", res_conf101
    print("PASS [Class-II sub-part]: Confirmed tx_halt at h_anchor+1 passes tools/ L10109 spend-first -> ADMIT (omitted from SPEC-04 §3.3(4) L104)")


if __name__ == "__main__":
    main()

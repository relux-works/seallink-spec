#!/usr/bin/env python3
"""Phase-2 Empirical Verification — Tier-1 Name History, Roles, Mempool, at_height, & Brand-New NB-S2-01 (H-S2-05, H-S2-08, H-S2-09[T1], NB-S2-01)."""
from __future__ import annotations

import copy
from typing import Any

from lib_s2_common import (
    dummy_der_sig_hex,
    make_base_chainview,
    make_funding_tx,
    make_key_policy,
    make_multisig_policy,
    validate_chainview_schema,
)
import nc_rpc_adapter as nca
import seallink_ref as sl
import seallink_verifier as sv


def _make_journal(genesis: str) -> sv.FencedJournal:
    return sv.FencedJournal("34" * 32, chain_scope=("regtest", genesis), enabled_modules=sv.ALL_OPTIONAL_MODULES)


def _build_grant_and_invocation(
    cv: dict[str, Any],
    *,
    iss_name: str,
    iss_reg: dict[str, Any],
    iss_owner_pol: dict[str, Any],
    grant_priv: bytes,
    recent_h: int,
    anchor_h: int,
    seal_h: int,
    tag: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    grant_pk = sl.xonly_pubkey(grant_priv)
    rcpt_priv = sl.deterministic_privkey(f"rcpt-{tag}")
    rcpt_pk = sl.xonly_pubkey(rcpt_priv)
    exec_priv = sl.deterministic_privkey("exec-receipt-key")
    exec_pk = sl.xonly_pubkey(exec_priv)
    _, seal_pol, seal_spk = make_key_policy(f"gseal-{tag}")
    _, link_pol, link_spk = make_key_policy(f"glink-{tag}")

    fund_txid = sl.sha256(f"fund-{tag}".encode()).hex()
    seal_txid = sl.sha256(f"seal-{tag}".encode()).hex()
    anc_txid = sl.sha256(f"anc-{tag}".encode()).hex()
    _, f_pol, f_spk = make_key_policy(f"funder-{tag}")

    # Deep funding tx at seal_h - 1 (for seal_tx) and anchor_h - 1 (for anc_tx)
    make_funding_tx(
        cv,
        fund_txid,
        seal_h - 1,
        {
            "0": {"script_pubkey_hex": f_spk.hex(), "value_sat": 50000},
            "1": {"script_pubkey_hex": f_spk.hex(), "value_sat": 50000},
        },
    )
    make_funding_tx(
        cv,
        seal_txid,
        seal_h,
        {
            "0": {"script_pubkey_hex": seal_spk.hex(), "value_sat": 10000},
            "1": {"script_pubkey_hex": link_spk.hex(), "value_sat": 10000},
        },
        prev_txid=fund_txid,
        prev_vout=0,
        prev_pol=f_pol,
    )
    target_str = f"mailbox:{iss_name}:inbox"
    gp = {
        "type": "seallink-grant/1",
        "network": "regtest",
        "genesis": cv["genesis"],
        "issuer": {
            "name": iss_name,
            "registration": iss_reg,
            "owner_policy": iss_owner_pol,
            "role_policy": {"m": 1, "pks": [grant_pk]},
        },
        "recipient": {"mode": "key", "key": rcpt_pk},
        "executor": {"name": iss_name, "key": exec_pk},
        "capabilities": [{"action": "mail/list", "target": target_str}],
        "recent_block": f"{recent_h:064x}",
        "not_before_height": recent_h,
        "not_after_height": recent_h + 20,
        "revocation": {
            "mode": "seal",
            "kind": "revocable",
            "construction": "W",
            "seal": {"txid": seal_txid, "vout": 0, "script_policy": seal_pol},
        },
    }
    grant_env = sl.sign_envelope(gp, [grant_priv])
    gid = sl.object_id(gp)
    iss_dig = sl.signing_digest({
        "genesis": cv["genesis"],
        "grant_content_addr": sl.content_addr(grant_env),
        "grant_id": gid,
        "type": "seallink-issuance/1",
    }).hex()
    op_01 = sl.encode_opreturn(0x01, iss_dig, loc_type=0x00).hex()
    cv["txs"][anc_txid] = {
        "confirmed_height": anchor_h,
        "block_hash": f"{anchor_h:064x}",
        "block_time": cv["block_times"][str(anchor_h)],
        "version": 2,
        "inputs": [
            sv.make_segwit_input(seal_txid, 1, witness_extra=[link_pol["pk"]], prevout_script_pubkey_hex=link_spk.hex()),
            sv.make_segwit_input(fund_txid, 1, witness_extra=[f_pol["pk"]], prevout_script_pubkey_hex=f_spk.hex()),
        ],
        "outputs": {"0": {"script_pubkey_hex": op_01, "value_sat": 0}},
    }
    inv_pl = {
        "type": "seallink-invocation/1",
        "network": "regtest",
        "genesis": cv["genesis"],
        "executor": {"name": iss_name, "key": exec_pk},
        "action": "mail/list",
        "target": target_str,
        "arguments": {"folder": "inbox", "page": 0},
        "proof_path": [{"grant_id": gid, "issuance_txid": anc_txid}],
        "nonce": sl.sha256(f"nonce-{tag}".encode()).hex(),
        "iat": cv["now"] - 10,
        "exp": cv["now"] + 300,
    }
    inv_env = sl.sign_envelope(inv_pl, [rcpt_priv])
    bundle = {
        "grants": [grant_env],
    }
    exec_cfg = {
        "name": iss_name,
        "key": exec_pk,
        "self_hosted": True,
        "pin": {"name": iss_name, "registration": iss_reg, "owner_policy": iss_owner_pol},
        "mailbox_bindings": {
            target_str: {"name": iss_name, "registration": iss_reg, "owner_policy": iss_owner_pol}
        },
    }
    return inv_env, bundle, exec_cfg


# ============================================================================
# H-S2-05: Unparseable mempool, Chained M1->M2, & 2-block reorg NAME_ROLE_CHANGED resurrection
# ============================================================================
def test_h_s2_05() -> None:
    print("\n--- H-S2-05: Unparseable Mempool, Chained M1->M2, & 2-Block Reorg NAME_ROLE_CHANGED Resurrection ---")
    cv = make_base_chainview(network="regtest", tip_height=106, now=1700002000)
    v = sv.Tier1Verifier(
        pinned_network="regtest",
        pinned_genesis=cv["genesis"],
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )
    _, pol_p, spk_p = make_key_policy("s205-owner-P")
    _, pol_q, spk_q = make_key_policy("s205-owner-Q")
    priv_a = sl.deterministic_privkey("s205-grant-KA")
    pk_a = sl.xonly_pubkey(priv_a)
    priv_b = sl.deterministic_privkey("s205-grant-KB")
    pk_b = sl.xonly_pubkey(priv_b)
    name = "id/s205"
    reg = {"txid": "10" * 32, "vout": 0}
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk_p, name=name.encode(), rand=b"\x01" * 16, value=sl.jcs_encode({"link": {"grant": pk_a}})).hex()
    u_kb_spk = sl.encode_name_output("NAME_UPDATE", spk_p, name=name.encode(), value=sl.jcs_encode({"link": {"grant": pk_b}})).hex()
    u_ka_spk = sl.encode_name_output("NAME_UPDATE", spk_p, name=name.encode(), value=sl.jcs_encode({"link": {"grant": pk_a}})).hex()
    u_q_spk = sl.encode_name_output("NAME_UPDATE", spk_q, name=name.encode(), value=b"{}").hex()

    base_u0 = {
        "op": "NAME_FIRSTUPDATE",
        "txid": reg["txid"],
        "vout": 0,
        "confirmed_height": 100,
        "block_hash": f"{100:064x}",
        "output_script_hex": u0_spk,
        "owner_policy": pol_p,
        "firstupdate_self_funded": True,
    }

    # 1. {"unparseable": true} in mempool_updates -> NAME_HISTORY_UNAVAILABLE, 0 closures
    cv_unp = copy.deepcopy(cv)
    cv_unp["names"][name] = {"registration": reg, "updates": [base_u0], "mempool_updates": [{"txid": "ab" * 32, "unparseable": True}]}
    validate_chainview_schema(cv_unp)
    nrec_u, _ = v.resolve_name(name, sv.ChainView(cv_unp), expected_owner_policy=pol_p)
    _, err_unp = v.resolve_role_policy(nrec_u, "grant")
    print(f"  [1] unparseable:true mempool update: {err_unp}")
    assert err_unp == "NAME_HISTORY_UNAVAILABLE"

    # 2a. Chained mempool M1(0x01, KA->KB) -> M2(0x01, KB->KA) bounce-back -> NAME_ROLE_CHANGED
    cv_bb = copy.deepcopy(cv)
    cv_bb["names"][name] = {
        "registration": reg,
        "updates": [base_u0],
        "mempool_updates": [
            {"op": "NAME_UPDATE", "txid": "21" * 32, "vout": 0, "output_script_hex": u_kb_spk, "owner_policy": pol_p,
             "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p}},
            {"op": "NAME_UPDATE", "txid": "22" * 32, "vout": 0, "output_script_hex": u_ka_spk, "owner_policy": pol_p,
             "prev_input": {"txid": "21" * 32, "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p}},
        ],
    }
    validate_chainview_schema(cv_bb)
    nrec_bb, _ = v.resolve_name(name, sv.ChainView(cv_bb), expected_owner_policy=pol_p)
    _, err_bb = v.resolve_role_policy(nrec_bb, "grant")
    print(f"  [2a] Chained mempool M1(KA->KB)->M2(KB->KA): {err_bb}")
    assert err_bb == "NAME_ROLE_CHANGED"

    # 2b. Chained mempool M1(P->Q) -> M2(Q->P) -> NAME_OWNER_MISMATCH
    cv_pq = copy.deepcopy(cv)
    cv_pq["names"][name] = {
        "registration": reg,
        "updates": [base_u0],
        "mempool_updates": [
            {"op": "NAME_UPDATE", "txid": "23" * 32, "vout": 0, "output_script_hex": u_q_spk, "owner_policy": pol_q,
             "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p}},
            {"op": "NAME_UPDATE", "txid": "24" * 32, "vout": 0, "output_script_hex": u_ka_spk, "owner_policy": pol_p,
             "prev_input": {"txid": "23" * 32, "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_q}},
        ],
    }
    validate_chainview_schema(cv_pq)
    nrec_pq, _ = v.resolve_name(name, sv.ChainView(cv_pq), expected_owner_policy=pol_p)
    _, err_pq = v.resolve_role_policy(nrec_pq, "grant")
    print(f"  [2b] Chained mempool M1(P->Q)->M2(Q->P): {err_pq}")
    assert err_pq == "NAME_OWNER_MISMATCH"

    # 2c. Chained mempool M1(0x81, P->P) -> M2(0x01, P->P, KA->KB) -> NAME_ROLE_CHANGED
    cv_81 = copy.deepcopy(cv)
    cv_81["names"][name] = {
        "registration": reg,
        "updates": [base_u0],
        "mempool_updates": [
            {"op": "NAME_UPDATE", "txid": "25" * 32, "vout": 0, "output_script_hex": u_ka_spk, "owner_policy": pol_p,
             "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x81], "witness_policy": pol_p}},
            {"op": "NAME_UPDATE", "txid": "26" * 32, "vout": 0, "output_script_hex": u_kb_spk, "owner_policy": pol_p,
             "prev_input": {"txid": "25" * 32, "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p}},
        ],
    }
    validate_chainview_schema(cv_81)
    nrec_81, _ = v.resolve_name(name, sv.ChainView(cv_81), expected_owner_policy=pol_p)
    _, err_81 = v.resolve_role_policy(nrec_81, "grant")
    print(f"  [2c] Chained mempool M1(0x81 P->P)->M2(0x01 P->P KA->KB): {err_81}")
    assert err_81 == "NAME_ROLE_CHANGED"

    # 2d. EXPLOIT A: Chained mempool M1(0x01, P->P, KA->KB) -> M2(P->Q):
    #     admit_and_reserve returns NAME_OWNER_MISMATCH with 0 durable NAME_ROLE_CHANGED closures!
    #     After M1 & M2 evict from mempool, KA RESURRECTS and ADMITS!
    cv_m12 = copy.deepcopy(cv)
    cv_m12["names"][name] = {
        "registration": reg,
        "updates": [base_u0],
        "mempool_updates": [
            {"op": "NAME_UPDATE", "txid": "27" * 32, "vout": 0, "output_script_hex": u_kb_spk, "owner_policy": pol_p,
             "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p}},
            {"op": "NAME_UPDATE", "txid": "28" * 32, "vout": 0, "output_script_hex": u_q_spk, "owner_policy": pol_q,
             "prev_input": {"txid": "27" * 32, "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p}},
        ],
    }
    inv_m, bun_m, ecfg_m = _build_grant_and_invocation(
        cv_m12, iss_name=name, iss_reg=reg, iss_owner_pol=pol_p, grant_priv=priv_a,
        recent_h=100, anchor_h=102, seal_h=102, tag="m12-exploit",
    )
    validate_chainview_schema(cv_m12)
    j_m12 = _make_journal(cv_m12["genesis"])
    r_m12 = v.admit_and_reserve(inv_m, bun_m, sv.ChainView(cv_m12), j_m12, ecfg_m)
    print(f"  [2d EXPLOIT A Step 1] M1(KA->KB)->M2(P->Q) in mempool: {r_m12.verdict} {r_m12.refusal_code}, closures={len(j_m12.entries)}")
    assert r_m12.verdict == "REFUSE" and r_m12.refusal_code == "NAME_OWNER_MISMATCH" and len(j_m12.entries) == 0

    # Now M1 & M2 evict from mempool -> replay SAME KA grant against SAME journal j_m12 -> RESURRECTS & ADMITS!
    cv_evict = copy.deepcopy(cv_m12)
    cv_evict["names"][name].pop("mempool_updates")
    r_resurrect_m = v.admit_and_reserve(inv_m, bun_m, sv.ChainView(cv_evict), j_m12, ecfg_m)
    print(f"  [2d EXPLOIT A Step 2] After mempool eviction of M1+M2, KA grant: {r_resurrect_m.verdict} (RESURRECTED!)")
    assert r_resurrect_m.verdict == "ADMIT"

    # Paired Honest Control for 2d: M1(KA->KB) alone writes durable NAME_ROLE_CHANGED closure & blocks eviction resurrection!
    cv_m1_only = copy.deepcopy(cv_m12)
    cv_m1_only["names"][name]["mempool_updates"] = [cv_m12["names"][name]["mempool_updates"][0]]
    j_ctrl_m1 = _make_journal(cv_m1_only["genesis"])
    r_m1 = v.admit_and_reserve(inv_m, bun_m, sv.ChainView(cv_m1_only), j_ctrl_m1, ecfg_m)
    r_m1_after = v.admit_and_reserve(inv_m, bun_m, sv.ChainView(cv_evict), j_ctrl_m1, ecfg_m)
    print(f"  [2d Control] M1 alone: {r_m1.refusal_code} (closures={len(j_ctrl_m1.entries)}); post-eviction: {r_m1_after.refusal_code}")
    assert r_m1.refusal_code == "NAME_ROLE_CHANGED" and len(j_ctrl_m1.entries) == 1
    assert r_m1_after.refusal_code == "NAME_ROLE_CHANGED"

    # 3. EXPLOIT B: 2-block reorg NAME_ROLE_CHANGED resurrection!
    #    KA->KB confirmed at h=105, observed at tip=106 -> observed_height=106, retired_before_height=106 (floor <= observed_height!).
    #    2-block reorg wipes blocks 105-106 (KB vanishes!). New KA grant G2 with recent_block=106, anchor=107 ADMITS!
    cv_rot = make_base_chainview(network="regtest", tip_height=106, now=1700002000)
    u_rot_105 = {
        "op": "NAME_UPDATE",
        "txid": "31" * 32,
        "vout": 0,
        "confirmed_height": 105,
        "block_hash": f"{105:064x}",
        "output_script_hex": u_kb_spk,
        "owner_policy": pol_p,
        "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol_p},
    }
    cv_rot["names"][name] = {"registration": reg, "updates": [base_u0, u_rot_105]}
    inv_g1, bun_g1, ecfg_g1 = _build_grant_and_invocation(
        cv_rot, iss_name=name, iss_reg=reg, iss_owner_pol=pol_p, grant_priv=priv_a,
        recent_h=100, anchor_h=102, seal_h=102, tag="reorg-g1",
    )
    validate_chainview_schema(cv_rot)
    j_reorg = _make_journal(cv_rot["genesis"])
    r_g1 = v.admit_and_reserve(inv_g1, bun_g1, sv.ChainView(cv_rot), j_reorg, ecfg_g1)
    assert r_g1.verdict == "REFUSE" and r_g1.refusal_code == "NAME_ROLE_CHANGED" and len(j_reorg.entries) == 1
    cl_body = j_reorg.entries[0]["body"]
    print(f"  [3 EXPLOIT B Step 1] KA->KB@105 observed at tip=106: observed_height={cl_body['observed_height']}, retired_before_height={cl_body['subject']['retired_before_height']}")
    assert cl_body["observed_height"] == 106 and cl_body["subject"]["retired_before_height"] == 106

    # Now 2-block reorg replaces 105..106 -> tip=107 WITHOUT u_rot_105 (KA was NEVER departed & returned!)
    cv_reorg2 = make_base_chainview(network="regtest", tip_height=107, now=1700002010)
    cv_reorg2["names"][name] = {"registration": reg, "updates": [base_u0]}
    inv_g2, bun_g2, ecfg_g2 = _build_grant_and_invocation(
        cv_reorg2, iss_name=name, iss_reg=reg, iss_owner_pol=pol_p, grant_priv=priv_a,
        recent_h=106, anchor_h=107, seal_h=107, tag="reorg-g2",
    )
    validate_chainview_schema(cv_reorg2)
    r_g2 = v.admit_and_reserve(inv_g2, bun_g2, sv.ChainView(cv_reorg2), j_reorg, ecfg_g2)
    print(f"  [3 EXPLOIT B Step 2] Post-2-block-reorg NEW KA grant (recent_h=106): {r_g2.verdict} (RESURRECTED!)")
    assert r_g2.verdict == "ADMIT"

    # Paired Honest Control: 1-block reorg (observed at tip=105 -> observed_height=105 < floor=106) -> REFUSES NAME_ROLE_CHANGED!
    cv_rot105 = make_base_chainview(network="regtest", tip_height=105, now=1700001990)
    cv_rot105["names"][name] = {"registration": reg, "updates": [base_u0, u_rot_105]}
    inv_g1c, bun_g1c, ecfg_g1c = _build_grant_and_invocation(
        cv_rot105, iss_name=name, iss_reg=reg, iss_owner_pol=pol_p, grant_priv=priv_a,
        recent_h=100, anchor_h=102, seal_h=102, tag="reorg1-g1",
    )
    j_reorg1 = _make_journal(cv_rot105["genesis"])
    r_1c = v.admit_and_reserve(inv_g1c, bun_g1c, sv.ChainView(cv_rot105), j_reorg1, ecfg_g1c)
    assert r_1c.refusal_code == "NAME_ROLE_CHANGED"
    r_g2_ctrl = v.admit_and_reserve(inv_g2, bun_g2, sv.ChainView(cv_reorg2), j_reorg1, ecfg_g2)
    print(f"  [3 Control] 1-block reorg (observed_h=105 < floor=106) blocks G2: {r_g2_ctrl.verdict} {r_g2_ctrl.refusal_code}")
    assert r_g2_ctrl.verdict == "REFUSE" and r_g2_ctrl.refusal_code == "NAME_ROLE_CHANGED"


# ============================================================================
# H-S2-08: Tier-1 unknown_unspent_spk non-SegWit misclassification & owner_policy vs output_script_hex desync
# ============================================================================
def test_h_s2_08() -> None:
    print("\n--- H-S2-08: Tier-1 unknown_unspent_spk Non-SegWit & owner_policy/output_script_hex Desync ---")
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    _, pol1, spk1 = make_key_policy("s208-k1")
    _, pol2, spk2 = make_key_policy("s208-k2")
    p2pkh_spk = bytes.fromhex("76a914" + "55" * 20 + "88ac")
    name = "id/s208"
    reg = {"txid": "10" * 32, "vout": 0}
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=b"\x01" * 16, value=b"{}").hex()
    u1_p2pkh_spk = sl.encode_name_output("NAME_UPDATE", p2pkh_spk, name=name.encode(), value=b"{}").hex()

    # EXPLOIT A: updates[1] is legacy P2PKH encoded as unknown_unspent_spk (valid under chainview.schema.json:63!)
    # resolve_name(require_writer=False) ADMITS it AND treats custody_broken=False (bypassing post-at_height stopped_at_h_seg too)!
    cv_unk_p2pkh = copy.deepcopy(cv)
    cv_unk_p2pkh["names"][name] = {
        "registration": reg,
        "history_truncated": True,
        "first_error_height": 15,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
                "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
            },
            {
                "op": "NAME_UPDATE", "txid": "12" * 32, "vout": 0, "confirmed_height": 12, "block_hash": f"{12:064x}",
                "output_script_hex": u1_p2pkh_spk,
                "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": p2pkh_spk.hex()},
                "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol1},
            },
        ],
    }
    validate_chainview_schema(cv_unk_p2pkh)
    # 1) Live resolve_name(require_writer=False, history_truncated=False) ADMITS non-SegWit P2PKH!
    cv_unk_live = copy.deepcopy(cv_unk_p2pkh)
    cv_unk_live["names"][name]["history_truncated"] = False
    rec_unk, err_unk = v.resolve_name(name, sv.ChainView(cv_unk_live), require_writer=False)
    print(f"  [EXPLOIT A1] Live unknown_unspent_spk(P2PKH) require_writer=False: err={err_unk}, owner_policy={rec_unk['owner_policy']['kind'] if rec_unk else None}")
    assert err_unk is None and rec_unk is not None

    # 2) Historical at_height=11 with history_truncated=True, first_error_height=15:
    #    Because unknown_unspent_spk(P2PKH) misclassified custody_broken=False instead of True,
    #    stop-at-h_seg(12) FAILS to trigger -> BRICKS pre-theft historical read with NAME_HISTORY_UNAVAILABLE!
    _, err_hist_unk = v.resolve_name(name, sv.ChainView(cv_unk_p2pkh), expected_owner_policy=pol1, at_height=11)
    # Paired Honest Control: encoding P2PKH as unsupported_script sets custody_broken=True -> live refuses CHAIN_SCRIPT_UNSUPPORTED & historical ADMITS!
    cv_unsup_p2pkh = copy.deepcopy(cv_unk_p2pkh)
    cv_unsup_p2pkh["names"][name]["updates"][1]["owner_policy"] = {"kind": "unsupported_script", "spk_hex": p2pkh_spk.hex()}
    cv_unsup_live = copy.deepcopy(cv_unsup_p2pkh)
    cv_unsup_live["names"][name]["history_truncated"] = False
    _, err_live_ctrl = v.resolve_name(name, sv.ChainView(cv_unsup_live), require_writer=False)
    rec_hist_ctrl, err_hist_ctrl = v.resolve_name(name, sv.ChainView(cv_unsup_p2pkh), expected_owner_policy=pol1, at_height=11)
    print(f"  [EXPLOIT A2] Historical at_height=11 w/ unknown_unspent_spk(P2PKH): {err_hist_unk} (Control unsupported_script: live={err_live_ctrl}, hist={err_hist_ctrl})")
    assert err_hist_unk == "NAME_HISTORY_UNAVAILABLE"
    assert err_live_ctrl == "CHAIN_SCRIPT_UNSUPPORTED" and err_hist_ctrl is None and rec_hist_ctrl is not None

    # EXPLOIT B: Historical updates[0].owner_policy (pol1) desynced from updates[0].output_script_hex trailing SPK (spk2)!
    cv_desync = copy.deepcopy(cv)
    u0_wrong_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk2, name=name.encode(), rand=b"\x01" * 16, value=b"{}").hex()
    u1_ok_spk = sl.encode_name_output("NAME_UPDATE", spk1, name=name.encode(), value=b"{}").hex()
    cv_desync["names"][name] = {
        "registration": reg,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
                "output_script_hex": u0_wrong_spk,  # trailing SPK is spk2!
                "owner_policy": pol1,  # claims pol1!
                "firstupdate_self_funded": True,
            },
            {
                "op": "NAME_UPDATE", "txid": "12" * 32, "vout": 0, "confirmed_height": 12, "block_hash": f"{12:064x}",
                "output_script_hex": u1_ok_spk,
                "owner_policy": pol1,
                "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol1},
            },
        ],
    }
    validate_chainview_schema(cv_desync)
    rec_ds, err_ds = v.resolve_name(name, sv.ChainView(cv_desync), expected_owner_policy=pol1)
    # Paired control: desync on target_upd (idx=1) -> CHAIN_SCRIPT_UNSUPPORTED!
    cv_ds_tip = copy.deepcopy(cv_desync)
    cv_ds_tip["names"][name]["updates"][1]["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", spk2, name=name.encode(), value=b"{}").hex()
    _, err_ds_tip = v.resolve_name(name, sv.ChainView(cv_ds_tip), expected_owner_policy=pol1)
    print(f"  [EXPLOIT B] Historical updates[0] owner_policy vs output_script_hex desync: err={err_ds}; Control on tip: {err_ds_tip}")
    assert err_ds is None and rec_ds is not None and err_ds_tip == "CHAIN_SCRIPT_UNSUPPORTED"

    # Controls: firstupdate_self_funded=True + unknown_unspent_spk / bad prev_input / updates[0].op==NAME_UPDATE
    cv_fu_unk = copy.deepcopy(cv)
    cv_fu_unk["names"][name] = {
        "registration": reg,
        "updates": [{
            "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
            "output_script_hex": u0_spk, "owner_policy": {"kind": "unknown_unspent_spk", "spk_hex": spk1.hex()}, "firstupdate_self_funded": True,
        }],
    }
    _, err_fu_unk = v.resolve_name(name, sv.ChainView(cv_fu_unk), require_writer=False)
    assert err_fu_unk == "NAME_HISTORY_UNAVAILABLE"

    cv_fu_badpi = copy.deepcopy(cv)
    cv_fu_badpi["names"][name] = {
        "registration": reg,
        "updates": [{
            "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
            "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
            "prev_input": {"txid": "99" * 32, "vout": 0, "sighash_bytes": [0x81], "witness_policy": pol1},
        }],
    }
    _, err_fu_badpi = v.resolve_name(name, sv.ChainView(cv_fu_badpi), require_writer=True)
    assert err_fu_badpi == "NAME_WRITER_UNVERIFIED"

    cv_bad_op0 = copy.deepcopy(cv)
    cv_bad_op0["names"][name] = {
        "registration": reg,
        "updates": [{
            "op": "NAME_UPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
            "output_script_hex": u1_ok_spk, "owner_policy": pol1,
        }],
    }
    _, err_op0 = v.resolve_name(name, sv.ChainView(cv_bad_op0))
    assert err_op0 == "NAME_HISTORY_UNAVAILABLE"
    print(f"  [Controls] fu_self+unk={err_fu_unk}, fu_self+bad_prev_input={err_fu_badpi}, updates[0]=NAME_UPDATE={err_op0}")


# ============================================================================
# H-S2-09 (Tier-1): Future at_height > tip, inter-update expiry gap, retrograde heights, boundaries
# ============================================================================
def test_h_s2_09_tier1() -> None:
    print("\n--- H-S2-09 (Tier-1): at_height > tip, inter-update expiry gap, retrograde heights, boundaries ---")
    cv = make_base_chainview(network="regtest", tip_height=60, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True, max_history_steps=4)
    _, pol1, spk1 = make_key_policy("s209-k1")
    _, pol2, spk2 = make_key_policy("s209-k2")
    name = "id/s209"
    reg = {"txid": "10" * 32, "vout": 0}
    u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=b"\x01" * 16, value=b"{}").hex()
    u1_spk = sl.encode_name_output("NAME_UPDATE", spk1, name=name.encode(), value=b"{}").hex()

    # 1. EXPLOIT A: Future at_height (65) > tip_height (60) ADMITTED by Tier-1 resolve_name!
    cv_fut = copy.deepcopy(cv)
    cv_fut["names"][name] = {
        "registration": reg,
        "updates": [{
            "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 50, "block_hash": f"{50:064x}",
            "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
        }],
    }
    validate_chainview_schema(cv_fut)
    rec_fut, err_fut = v.resolve_name(name, sv.ChainView(cv_fut), expected_owner_policy=pol1, at_height=65)
    print(f"  [EXPLOIT A] Tier-1 resolve_name(at_height=65 > tip=60): err={err_fut}, admitted={rec_fut is not None}")
    assert err_fut is None and rec_fut is not None

    # 2. EXPLOIT B: Inter-update expiry gap (h_0=10, h_1=50 >= 10+30 on regtest!) ADMITTED by Tier-1 resolve_name!
    cv_gap = copy.deepcopy(cv)
    cv_gap["names"][name] = {
        "registration": reg,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
                "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
            },
            {
                "op": "NAME_UPDATE", "txid": "12" * 32, "vout": 0, "confirmed_height": 50, "block_hash": f"{50:064x}",
                "output_script_hex": u1_spk, "owner_policy": pol1,
                "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol1},
            },
        ],
    }
    validate_chainview_schema(cv_gap)
    rec_gap, err_gap = v.resolve_name(name, sv.ChainView(cv_gap), expected_owner_policy=pol1)
    print(f"  [EXPLOIT B] Tier-1 resolve_name inter-update expiry gap (h0=10, h1=50 >= 10+30): err={err_gap}, admitted={rec_gap is not None}")
    assert err_gap is None and rec_gap is not None

    # 3. EXPLOIT C: Retrograde update height (h_0=50, h_1=20) ADMITTED by Tier-1 resolve_name (even at at_height=30 < reg_h=50!)!
    cv_retro = copy.deepcopy(cv)
    cv_retro["names"][name] = {
        "registration": reg,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 50, "block_hash": f"{50:064x}",
                "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
            },
            {
                "op": "NAME_UPDATE", "txid": "12" * 32, "vout": 0, "confirmed_height": 20, "block_hash": f"{20:064x}",
                "output_script_hex": u1_spk, "owner_policy": pol1,
                "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol1},
            },
        ],
    }
    validate_chainview_schema(cv_retro)
    rec_retro, err_retro = v.resolve_name(name, sv.ChainView(cv_retro), expected_owner_policy=pol1, at_height=30)
    print(f"  [EXPLOIT C] Tier-1 resolve_name retrograde heights (u0@50, u1@20) at at_height=30: err={err_retro}, admitted={rec_retro is not None}")
    assert err_retro is None and rec_retro is not None

    # 4. Controls: falsy at_height=0, -1, reg_h-1, reg_h, reg_h+D-1, reg_h+D, & entries_seen cap (4 vs 5)
    cv_bnd = copy.deepcopy(cv)
    cv_bnd["names"][name] = {
        "registration": reg,
        "updates": [{
            "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
            "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
        }],
    }
    for ah, exp_e in [(-1, "NAME_HISTORY_UNAVAILABLE"), (0, "NAME_HISTORY_UNAVAILABLE"), (9, "NAME_HISTORY_UNAVAILABLE"), (10, None), (39, None), (40, "NAME_EXPIRED")]:
        _, e = v.resolve_name(name, sv.ChainView(cv_bnd), expected_owner_policy=pol1, at_height=ah)
        assert e == exp_e, f"at_height={ah}: expected {exp_e}, got {e}"
    # entries_seen=5 (> max_history_steps=4): live refused, historical at_height with 4 entries <= at_height ADMITS!
    upds5 = [cv_bnd["names"][name]["updates"][0]]
    for i in range(1, 5):
        upds5.append({
            "op": "NAME_UPDATE", "txid": f"{10 + i:02x}" * 32, "vout": 0, "confirmed_height": 10 + i, "block_hash": f"{10 + i:064x}",
            "output_script_hex": u1_spk, "owner_policy": pol1,
            "prev_input": {"txid": upds5[-1]["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol1},
        })
    cv_cap = copy.deepcopy(cv)
    cv_cap["names"][name] = {"registration": reg, "updates": upds5}
    _, e_cap_live = v.resolve_name(name, sv.ChainView(cv_cap), expected_owner_policy=pol1)
    _, e_cap_ah13 = v.resolve_name(name, sv.ChainView(cv_cap), expected_owner_policy=pol1, at_height=13)
    _, e_cap_ah14 = v.resolve_name(name, sv.ChainView(cv_cap), expected_owner_policy=pol1, at_height=14)
    print(f"  [Controls] Boundary matrix OK; cap=4 w/ 5 updates: live={e_cap_live}, at_h=13(4 entries)={e_cap_ah13}, at_h=14(5 entries)={e_cap_ah14}")
    assert e_cap_live == "NAME_HISTORY_UNAVAILABLE" and e_cap_ah13 is None and e_cap_ah14 == "NAME_HISTORY_UNAVAILABLE"


# ============================================================================
# BRAND-NEW NB-S2-01: Forbidden non-OwnerScriptPolicy (single_use_1_of_2 / guardian_slot_pending)
# accepted as valid name owner_policy with owner_authored=True, custody_broken=False!
# ============================================================================
def test_nb_s2_01_non_owner_script_policy_on_name() -> None:
    print("\n--- BRAND-NEW NB-S2-01: single_use_1_of_2 / guardian_slot_pending accepted as name owner_policy (owner_authored=True, custody_broken=False)! ---")
    cv = make_base_chainview(network="regtest", tip_height=20, now=1700001000)
    v = sv.Tier1Verifier(pinned_network="regtest", pinned_genesis=cv["genesis"], enforce_schemas=True, require_jsonschema=True)
    _, pol1, spk1 = make_key_policy("nb01-k1")
    _, disp_pol, _ = make_key_policy("nb01-disp")
    _, chal_pol, _ = make_key_policy("nb01-chal")
    _, guard_pol, _ = make_key_policy("nb01-guard")
    g_priv = sl.deterministic_privkey("nb01-role-grant")
    g_pk = sl.xonly_pubkey(g_priv)

    # 1) single_use_1_of_2 (FORBIDDEN as OwnerScriptPolicy by SPEC-02:87 & common.schema.json!)
    su_pol = {"kind": "branch", "template": "single_use_1_of_2", "keys": {"issuer": disp_pol["pk"], "grantee": guard_pol["pk"]}}
    su_spk, _ = sl.compile_script_policy(su_pol)
    # 2) guardian_slot_pending with 3-of-3 disposer! (Note _witness_authorship falls through to counts={1}!)
    _, ms3_pol, _, _ = make_multisig_policy(["nb01-d1", "nb01-d2", "nb01-d3"], 3)
    gsp_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": 144,
        "keys": {"disposer": {"m": 3, "pks": ms3_pol["pks"]}, "challenger": chal_pol["pk"], "guardian": guard_pol["pk"]},
    }
    gsp_spk, _ = sl.compile_script_policy(gsp_pol)

    for lbl, bad_pol, bad_spk in [("single_use_1_of_2", su_pol, su_spk), ("guardian_slot_pending(3-of-3 disp)", gsp_pol, gsp_spk)]:
        cv_t = copy.deepcopy(cv)
        name = "id/nb01"
        reg = {"txid": "10" * 32, "vout": 0}
        val_b = sl.jcs_encode({"link": {"grant": g_pk}})
        u0_spk = sl.encode_name_output("NAME_FIRSTUPDATE", spk1, name=name.encode(), rand=b"\x01" * 16, value=b"{}").hex()
        u1_spk = sl.encode_name_output("NAME_UPDATE", bad_spk, name=name.encode(), value=b"{}").hex()
        u2_spk = sl.encode_name_output("NAME_UPDATE", bad_spk, name=name.encode(), value=val_b).hex()
        op_0b = sl.encode_opreturn(0x0B, "aa" * 32, loc_type=0x00, h_c=11).hex()
        cv_t["names"][name] = {
            "registration": reg,
            "updates": [
                {
                    "op": "NAME_FIRSTUPDATE", "txid": reg["txid"], "vout": 0, "confirmed_height": 10, "block_hash": f"{10:064x}",
                    "output_script_hex": u0_spk, "owner_policy": pol1, "firstupdate_self_funded": True,
                },
                {
                    "op": "NAME_UPDATE", "txid": "11" * 32, "vout": 0, "confirmed_height": 11, "block_hash": f"{11:064x}",
                    "output_script_hex": u1_spk, "owner_policy": bad_pol,
                    "prev_input": {"txid": reg["txid"], "vout": 0, "sighash_bytes": [0x01], "witness_policy": pol1},
                },
                {
                    "op": "NAME_UPDATE", "txid": "12" * 32, "vout": 0, "confirmed_height": 12, "block_hash": f"{12:064x}",
                    "output_script_hex": u2_spk, "owner_policy": bad_pol,
                    "prev_input": {"txid": "11" * 32, "vout": 0, "sighash_bytes": [0x01], "witness_policy": bad_pol},
                    "opreturns": [{"vout": 1, "script_pubkey_hex": op_0b, "value_sat": 0}],
                },
            ],
        }
        # PASSES STRICT DRAFT 2020-12 chainview.schema.json!
        validate_chainview_schema(cv_t)
        rec, err = v.resolve_name(name, sv.ChainView(cv_t), expected_owner_policy=bad_pol, require_writer=True)
        rpol, rerr = v.resolve_role_policy(rec, "grant") if rec else (None, None)
        print(
            f"  [NB-S2-01 EXPLOIT] {lbl} as name owner_policy: resolve_name err={err}, "
            f"role_policy={rpol}, 0x0b_breaks={len((rec or {}).get('_compromised_breaks', []))}"
        )
        assert err is None and rec is not None and rerr is None and rpol == {"m": 1, "pks": [g_pk]}
        assert len(rec["_compromised_breaks"]) == 1

    # Paired Honest Control: common.schema.json#/$defs/OwnerScriptPolicy strictly FORBIDS both templates!
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/OwnerScriptPolicy", su_pol, require_jsonschema=True) is not None
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/OwnerScriptPolicy", gsp_pol, require_jsonschema=True) is not None
    assert sv.validate_against_schema("schemas/common.schema.json#/$defs/OwnerScriptPolicy", pol1, require_jsonschema=True) is None
    print("  [Honest Control] common.schema.json#/$defs/OwnerScriptPolicy rejects both single_use_1_of_2 & guardian_slot_pending (accepts key)!")


if __name__ == "__main__":
    test_h_s2_05()
    test_h_s2_08()
    test_h_s2_09_tier1()
    test_nb_s2_01_non_owner_script_policy_on_name()
    print("\nALL s2_t4_tier1_names_roles_mempool.py assertions PASSED!")

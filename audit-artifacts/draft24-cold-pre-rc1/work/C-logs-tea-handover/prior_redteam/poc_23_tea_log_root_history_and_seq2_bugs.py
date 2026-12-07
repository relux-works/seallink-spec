#!/usr/bin/env python3
"""PoC for F-23: TEA Unpersisted log_root_height Split-Brain, Stop-at-TEA History Bricking,
and Non-Terminal TEA.seq + 2 Bypass (H4-05(2, 3, 4) Class I HIGH/MEDIUM).

Demonstrates:
  1. H4-05(2) [Class I HIGH] (invocation.schema.json:925, log.schema.json:343;
     seallink_verifier.py:10887,11352): Neither FencedJournal log-head nor
     TrustedEpochAnchor persists log_root_height. Under a post-custody-break
     0x0b(role="log_seal", h_c=749635) after non-SIGHASH_ALL transfer at
     h_seg=749630 (with L0 genesis at 749620 < 749630), cold verifier returns
     ADMIT, while warm journal verifier AND TEA verifier both return
     REFUSE CRED_ISSUER_CLOSED (split-brain).
     Negative control: removing the thief's 0x0b break makes warm and TEA ADMIT.
  2. H4-05(3) [Class I HIGH] (SPEC-05:157-159; seallink_verifier.py:9855-9879,
     10259-10291,10799,12631-12667): Stop-at-TEA permanently bricks pre-TEA
     historical items and rotated-key StateRecordInclusion. Valid act0 +
     reinst0 in L0 under head L2 returns ADMIT without TEA (negative control),
     yet returns REFUSE CHAIN_FRAME_INVALID with TEA at L1(seq=2, terminal=True)
     under BOTH short ([L1_2]) and full ([L1_2, L0_2]) predecessor_chain.
  3. H4-05(4) [Class I MEDIUM] (seallink_verifier.py:10613-10626,10669,
     10977-11025): Non-terminal TEA.seq + 2 bypasses R22-4 F-07
     checkpoint_state_id validation. Forged cp_2 (TEA.seq + 1) with bogus
     prev_checkpoint_id returns REFUSE LOG_COMPROMISED (negative control),
     whereas forged cp_3 (TEA.seq + 2, spending cp_2:1) with bogus
     checkpoints_root returns ADMIT.
"""

from pathlib import Path
import copy
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk:{h}")


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "pk33": pk33,
        "pol": pol,
        "spk": sl.compile_script_policy(pol)[0].hex(),
    }


def make_chain(genesis: str, tip_h: int = 750000, now: int = 1770000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 500, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 500, tip_h + 1)}
    fk = kp("f23-funder")
    ftx = h32("f23-fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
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
                "block_hash": bh(tip_h - 400),
                "block_time": btimes[str(tip_h - 400)],
                "confirmed_height": tip_h - 400,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def winp(ch: dict, prev_txid: str = None, prev_vout: int = 0, key: dict = None, sighash: int = 0x01) -> dict:
    ptx = prev_txid or ch["_ftx"]
    ki = key or ch["_fk"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"]
    )


def add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs: list = None, opreturn_hex: str = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [winp(ch)],
        "outputs": outs,
    }


def clean(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def add_name(
    ch: dict,
    name: str,
    reg: dict,
    owner_k: dict,
    val_obj: dict,
    first_h: int = 749600,
    upd_h: int = 749610,
    extra: list = None,
) -> dict:
    rec = sv.make_name_history(
        name, reg, owner_k["pol"], val_obj, first_height=first_h, update_height=upd_h, extra_updates=extra
    )
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    GEN = v.pinned_genesis

    # ==================== PART 1: H4-05(2) Unpersisted log_root_height split-brain ====================
    ch_h2 = make_chain(GEN)
    ko_h2, k_thief, kn_h2, ks_h2_0, ks_h2_1 = (
        kp("f23-h52-o"),
        kp("f23-h52-thief"),
        kp("f23-h52-n"),
        kp("f23-h52-s0"),
        kp("f23-h52-s1"),
    )
    reg_h2 = {"txid": h32("f23-h52-reg"), "vout": 0}
    t_steal = h32("f23-h52-steal")
    t_tval = h32("f23-h52-thief-val")
    t_brk_ls = h32("f23-h52-brk-ls")
    brk_ls_p = {
        "genesis": GEN,
        "h_c": 749635,
        "issuer": {"name": "id/sb", "registration": reg_h2},
        "name_input": {"txid": t_tval, "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    rec_h2 = add_name(
        ch_h2,
        "id/sb",
        reg_h2,
        ko_h2,
        {"link": {"notary": kn_h2["xonly"]}},
        first_h=749600,
        upd_h=749610,
        extra=[
            {"txid": t_steal, "confirmed_height": 749630, "owner_policy": k_thief["pol"], "value": {"link": {"notary": kn_h2["xonly"]}}},
            {"txid": t_tval, "confirmed_height": 749632, "owner_policy": k_thief["pol"], "value": {"link": {"notary": kn_h2["xonly"]}}},
            {
                "txid": t_brk_ls,
                "confirmed_height": 749670,
                "owner_policy": k_thief["pol"],
                "value": {"link": {"notary": kn_h2["xonly"]}},
                "opreturn_hex": sl.encode_opreturn(0x0b, sl.signing_digest(brk_ls_p).hex(), h_c=749635).hex(),
            },
        ],
    )
    # Custody break at h_seg = 749630 via non-SIGHASH_ALL spend
    rec_h2["updates"][2]["prev_input"]["sighash_bytes"] = [0x82]
    brks_dbg, err_dbg = v._scan_confirmed_0x0b_breaks(rec_h2, clean(ch_h2))
    assert err_dbg is None and len(brks_dbg) == 1 and brks_dbg[0]["post_break_h_seg"] == 749630, (brks_dbg, err_dbg)

    iss_h2_post = {
        "name": "id/sb",
        "owner_policy": k_thief["pol"],
        "registration": reg_h2,
        "role_policy": {"m": 1, "pks": [kn_h2["xonly"]]},
    }
    # L0 genesis at 749620 (< h_seg = 749630)
    g_h2_0 = h32("f23-h52-g0")
    add_tx(ch_h2, g_h2_0, 749620, {"0": {"script_pubkey_hex": ks_h2_0["spk"], "value_sat": 1000}})
    g_h2_0_op = {"txid": g_h2_0, "vout": 0}
    l0_h2_id = sl.compute_log_id("main", GEN, "notary", "id/sb", reg_h2, g_h2_0_op)
    p_h2_l0 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": g_h2_0_op,
        "handover_next_policy": ks_h2_1["pol"],
        "handover_next_vout": 1,
        "issuer": iss_h2_post,
        "log_id": l0_h2_id,
        "network": "main",
        "prev_log_outpoint": g_h2_0_op,
        "role": "notary",
        "seq": 1,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_h2_l0 = sl.sign_envelope(p_h2_l0, [kn_h2["sk"]])
    t_h2_l0 = h32("f23-h52-l0-term")
    ch_h2["txs"][g_h2_0]["outputs"]["0"]["spent_by_txid"] = t_h2_l0
    add_tx(
        ch_h2,
        t_h2_l0,
        749640,
        {"1": {"script_pubkey_hex": ks_h2_1["spk"], "value_sat": 1000}},
        inputs=[winp(ch_h2, g_h2_0, 0, key=ks_h2_0)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_h2_l0)).hex(),
    )
    g_h2_1_op = {"txid": t_h2_l0, "vout": 1}
    l1_h2_id = sl.compute_log_id(
        "main",
        GEN,
        "notary",
        "id/sb",
        reg_h2,
        g_h2_1_op,
        predecessor_log_id=l0_h2_id,
        predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    p_h2_l1 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": g_h2_1_op,
        "issuer": iss_h2_post,
        "log_id": l1_h2_id,
        "network": "main",
        "next_log_policy": ks_h2_1["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l0_h2_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": g_h2_1_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_h2_l1 = sl.sign_envelope(p_h2_l1, [kn_h2["sk"]])
    t_h2_l1 = h32("f23-h52-l1-1")
    ch_h2["txs"][t_h2_l0]["outputs"]["1"]["spent_by_txid"] = t_h2_l1
    add_tx(
        ch_h2,
        t_h2_l1,
        749660,
        {"1": {"script_pubkey_hex": ks_h2_1["spk"], "value_sat": 1000}},
        inputs=[winp(ch_h2, t_h2_l0, 1, key=ks_h2_1)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_h2_l1)).hex(),
    )

    r_sb_cold = v.verify_log_checkpoint(
        cp_h2_l1, t_h2_l1, clean(ch_h2), predecessor_chain=[{"checkpoint": cp_h2_l0, "checkpoint_txid": t_h2_l0}]
    )
    j_sb_warm = sv.FencedJournal(h32("j-sb-warm"), chain_scope=("main", GEN))
    ch_h2_before_l1 = copy.deepcopy(ch_h2)
    del ch_h2_before_l1["txs"][t_h2_l0]["outputs"]["1"]["spent_by_txid"]
    del ch_h2_before_l1["txs"][t_h2_l1]
    r_l0_warm = v.verify_log_checkpoint(cp_h2_l0, t_h2_l0, clean(ch_h2_before_l1), journal=j_sb_warm)
    assert r_l0_warm.verdict == "ADMIT", r_l0_warm
    r_sb_warm = v.verify_log_checkpoint(cp_h2_l1, t_h2_l1, clean(ch_h2), journal=j_sb_warm)
    tea_h2_l1 = {
        "checkpoint_state_id": sl.checkpoint_state_id(p_h2_l1),
        "checkpoint_txid": t_h2_l1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": g_h2_1_op,
        "issuer_name": "id/sb",
        "issuer_registration": reg_h2,
        "log_id": l1_h2_id,
        "next_log_policy": ks_h2_1["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l0_h2_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": l0_h2_id,
        "seq": 1,
        "terminal": False,
    }
    r_sb_tea = v.verify_log_checkpoint(cp_h2_l1, t_h2_l1, clean(ch_h2), trusted_epoch_anchor=tea_h2_l1)
    print(f"H4-05(2) Cold verifier (pred_chain):   {r_sb_cold.verdict} {r_sb_cold.refusal_code}")
    print(f"H4-05(2) Warm verifier (journal head): {r_sb_warm.verdict} {r_sb_warm.refusal_code}")
    print(f"H4-05(2) TEA verifier (TEA at L1):     {r_sb_tea.verdict} {r_sb_tea.refusal_code}")
    assert r_sb_cold.verdict == "ADMIT", r_sb_cold
    assert r_sb_warm.verdict == "REFUSE" and r_sb_warm.refusal_code == "CRED_ISSUER_CLOSED", r_sb_warm
    assert r_sb_tea.verdict == "REFUSE" and r_sb_tea.refusal_code == "CRED_ISSUER_CLOSED", r_sb_tea

    # Negative control: without the post-break 0x0b(log_seal), TEA verifier ADMITs L1.
    ch_h2_nobrk = copy.deepcopy(ch_h2)
    ch_h2_nobrk["names"]["id/sb"]["updates"] = ch_h2_nobrk["names"]["id/sb"]["updates"][:-1]
    r_sb_tea_ctrl = v.verify_log_checkpoint(cp_h2_l1, t_h2_l1, clean(ch_h2_nobrk), trusted_epoch_anchor=tea_h2_l1)
    print(f"H4-05(2) Neg ctrl TEA without 0x0b:    {r_sb_tea_ctrl.verdict} {r_sb_tea_ctrl.refusal_code}")
    assert r_sb_tea_ctrl.verdict == "ADMIT", r_sb_tea_ctrl

    # ==================== PART 2: H4-05(3) Stop-at-TEA bricks pre-TEA items & StateRecordInclusion ====================
    ch = make_chain(GEN)
    ko, kn1, kn2, ks0, ks1, ks2 = (
        kp("f23-h53-o"),
        kp("f23-h53-n1"),
        kp("f23-h53-n2"),
        kp("f23-h53-s0"),
        kp("f23-h53-s1"),
        kp("f23-h53-s2"),
    )
    reg = {"txid": h32("f23-h53-reg"), "vout": 0}
    add_name(
        ch,
        "id/tea",
        reg,
        ko,
        {"link": {"notary": kn1["xonly"]}},
        first_h=749600,
        upd_h=749610,
        extra=[{"txid": h32("f23-h53-rot"), "confirmed_height": 749665, "value": {"link": {"notary": kn2["xonly"]}}}],
    )
    iss_k1 = {"name": "id/tea", "owner_policy": ko["pol"], "registration": reg, "role_policy": {"m": 1, "pks": [kn1["xonly"]]}}
    iss_k2 = {"name": "id/tea", "owner_policy": ko["pol"], "registration": reg, "role_policy": {"m": 1, "pks": [kn2["xonly"]]}}

    g0_tx = h32("f23-h53-g0")
    add_tx(ch, g0_tx, 749650, {"0": {"script_pubkey_hex": ks0["spk"], "value_sat": 1000}})
    g0_op = {"txid": g0_tx, "vout": 0}
    l0_id = sl.compute_log_id("main", GEN, "notary", "id/tea", reg, g0_op)

    art_id = {"digest": h32("f23-art5"), "scheme": "sha256"}
    tgt_id = sl.artifact_target_id(art_id)
    act0 = sl.sign_envelope(
        {
            "act_kind": "artifact-notarization",
            "attested_at": ch["now"],
            "details": {"artifact_identity": art_id, "claims": [{"claim_id": "sec/ok", "verdict": "pass"}], "kind": "artifact-notarization"},
            "genesis": GEN,
            "lifecycle": "log_tracked",
            "log_id": l0_id,
            "network": "main",
            "notary": iss_k1,
            "target_sha256": tgt_id,
            "tip_hash": bh(749651),
            "tip_height": 749651,
            "type": "seallink-notary/1",
        },
        [kn1["sk"]],
    )
    act0_id = sl.object_id(act0["payload"])
    dk_act0 = f"act:{act0_id}|*"
    rev0 = sl.sign_envelope(
        {
            "denial_key": dk_act0,
            "genesis": GEN,
            "issued_at": ch["now"],
            "issuer": iss_k1,
            "log_id": l0_id,
            "network": "main",
            "reason_code": "temp",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [kn1["sk"]],
    )
    reinst0 = sl.sign_envelope(
        {
            "denial_key": dk_act0,
            "genesis": GEN,
            "issued_at": ch["now"],
            "issuer": iss_k1,
            "log_id": l0_id,
            "network": "main",
            "prev_record_id": sl.content_addr(rev0),
            "reason_code": "cleared",
            "role": "notary",
            "state_seq": 2,
            "type": "seallink-log-reinstatement/1",
        },
        [kn1["sk"]],
    )
    l0_b1_l1 = sl.log_entry_digest(0x01, sl.content_addr(act0))
    l0_b1_l2 = sl.log_entry_digest(0x02, sl.content_addr(rev0))
    l0_b1_root, l0_b1_pfs = sl.build_log_batch_root([l0_b1_l1, l0_b1_l2])
    dr_l0_1 = sl.smt_root({dk_act0: sl.content_addr(rev0)})
    p_l0_1 = {
        "batch_count": 2,
        "batch_root": l0_b1_root,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 2,
        "denials_root": dr_l0_1,
        "genesis": GEN,
        "genesis_seal_outpoint": g0_op,
        "issuer": iss_k1,
        "log_id": l0_id,
        "network": "main",
        "next_log_policy": ks0["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": g0_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_1 = sl.sign_envelope(p_l0_1, [kn1["sk"]])
    t_l0_1 = h32("f23-h53-l0-1")
    ch["txs"][g0_tx]["outputs"]["0"]["spent_by_txid"] = t_l0_1
    add_tx(
        ch,
        t_l0_1,
        749652,
        {"1": {"script_pubkey_hex": ks0["spk"], "value_sat": 1000}},
        inputs=[winp(ch, g0_tx, 0, key=ks0)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l0_1)).hex(),
    )
    sid_l0_1 = sl.checkpoint_state_id(p_l0_1)

    l0_b2_l = sl.log_entry_digest(0x03, sl.content_addr(reinst0))
    l0_b2_root, l0_b2_pfs = sl.build_log_batch_root([l0_b2_l])
    dr_l0_2 = sl.smt_root({dk_act0: sl.content_addr(reinst0)})
    p_l0_2 = {
        "batch_count": 1,
        "batch_root": l0_b2_root,
        "checkpoints_root": sl.ckpt_leaf(1, sid_l0_1).hex(),
        "cumulative_entries_count": 3,
        "denials_root": dr_l0_2,
        "genesis": GEN,
        "genesis_seal_outpoint": g0_op,
        "handover_next_policy": ks1["pol"],
        "handover_next_vout": 1,
        "issuer": iss_k1,
        "log_id": l0_id,
        "network": "main",
        "prev_checkpoint_id": sid_l0_1,
        "prev_log_outpoint": {"txid": t_l0_1, "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0_2 = sl.sign_envelope(p_l0_2, [kn1["sk"]])
    t_l0_2 = h32("f23-h53-l0-2")
    ch["txs"][t_l0_1]["outputs"]["1"]["spent_by_txid"] = t_l0_2
    add_tx(
        ch,
        t_l0_2,
        749660,
        {"1": {"script_pubkey_hex": ks1["spk"], "value_sat": 1000}},
        inputs=[winp(ch, t_l0_1, 1, key=ks0)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l0_2)).hex(),
    )

    g1_op = {"txid": t_l0_2, "vout": 1}
    l1_id = sl.compute_log_id(
        "main", GEN, "notary", "id/tea", reg, g1_op, predecessor_log_id=l0_id, predecessor_terminal_denials_root=dr_l0_2
    )
    p_l1_1 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": dr_l0_2,
        "genesis": GEN,
        "genesis_seal_outpoint": g1_op,
        "issuer": iss_k2,
        "log_id": l1_id,
        "network": "main",
        "next_log_policy": ks1["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l0_id,
        "predecessor_terminal_denials_root": dr_l0_2,
        "prev_log_outpoint": g1_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1_1 = sl.sign_envelope(p_l1_1, [kn2["sk"]])
    t_l1_1 = h32("f23-h53-l1-1")
    ch["txs"][t_l0_2]["outputs"]["1"]["spent_by_txid"] = t_l1_1
    add_tx(
        ch,
        t_l1_1,
        749670,
        {"1": {"script_pubkey_hex": ks1["spk"], "value_sat": 1000}},
        inputs=[winp(ch, t_l0_2, 1, key=ks1)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l1_1)).hex(),
    )
    sid_l1_1 = sl.checkpoint_state_id(p_l1_1)

    p_l1_2 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.ckpt_leaf(1, sid_l1_1).hex(),
        "cumulative_entries_count": 0,
        "denials_root": dr_l0_2,
        "genesis": GEN,
        "genesis_seal_outpoint": g1_op,
        "handover_next_policy": ks2["pol"],
        "handover_next_vout": 1,
        "issuer": iss_k2,
        "log_id": l1_id,
        "network": "main",
        "prev_checkpoint_id": sid_l1_1,
        "predecessor_log_id": l0_id,
        "prev_log_outpoint": {"txid": t_l1_1, "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1_2 = sl.sign_envelope(p_l1_2, [kn2["sk"]])
    t_l1_2 = h32("f23-h53-l1-2")
    ch["txs"][t_l1_1]["outputs"]["1"]["spent_by_txid"] = t_l1_2
    add_tx(
        ch,
        t_l1_2,
        749675,
        {"1": {"script_pubkey_hex": ks2["spk"], "value_sat": 1000}},
        inputs=[winp(ch, t_l1_1, 1, key=ks1)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l1_2)).hex(),
    )
    sid_l1_2 = sl.checkpoint_state_id(p_l1_2)

    g2_op = {"txid": t_l1_2, "vout": 1}
    l2_id = sl.compute_log_id(
        "main", GEN, "notary", "id/tea", reg, g2_op, predecessor_log_id=l1_id, predecessor_terminal_denials_root=dr_l0_2
    )
    p_l2_1 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": dr_l0_2,
        "genesis": GEN,
        "genesis_seal_outpoint": g2_op,
        "issuer": iss_k2,
        "log_id": l2_id,
        "network": "main",
        "next_log_policy": ks2["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l1_id,
        "predecessor_terminal_denials_root": dr_l0_2,
        "prev_log_outpoint": g2_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l2_1 = sl.sign_envelope(p_l2_1, [kn2["sk"]])
    t_l2_1 = h32("f23-h53-l2-1")
    ch["txs"][t_l1_2]["outputs"]["1"]["spent_by_txid"] = t_l2_1
    add_tx(
        ch,
        t_l2_1,
        749680,
        {"1": {"script_pubkey_hex": ks2["spk"], "value_sat": 1000}},
        inputs=[winp(ch, t_l1_2, 1, key=ks2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_l2_1)).hex(),
    )

    log_ctx_full = {
        "batch_proof": l0_b1_pfs[l0_b1_l1],
        "checkpoint": cp_l0_1,
        "checkpoint_txid": t_l0_1,
        "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sid_l0_1)], 0),
        "head_checkpoint": cp_l2_1,
        "head_checkpoint_txid": t_l2_1,
        "predecessor_chain": [
            {"checkpoint": cp_l1_2, "checkpoint_txid": t_l1_2},
            {"checkpoint": cp_l0_2, "checkpoint_txid": t_l0_2},
        ],
        "smt_proof": sl.smt_prove({dk_act0: sl.content_addr(reinst0)}, dk_act0),
        "state_record": reinst0,
        "state_record_inclusion": {"batch_proof": l0_b2_pfs[l0_b2_l], "checkpoint": cp_l0_2, "checkpoint_txid": t_l0_2},
    }
    tea_l1_term = {
        "checkpoint_state_id": sid_l1_2,
        "checkpoint_txid": t_l1_2,
        "denials_root": dr_l0_2,
        "genesis_seal_outpoint": g1_op,
        "handover_next_policy": ks2["pol"],
        "handover_next_vout": 1,
        "issuer_name": "id/tea",
        "issuer_registration": reg,
        "log_id": l1_id,
        "predecessor_log_id": l0_id,
        "predecessor_terminal_denials_root": dr_l0_2,
        "root_log_id": l0_id,
        "seq": 2,
        "terminal": True,
    }
    r_no_tea = v.verify_notary_act(act0, None, clean(ch), log_ctx=log_ctx_full)
    log_ctx_tea_short = {**log_ctx_full, "predecessor_chain": [{"checkpoint": cp_l1_2, "checkpoint_txid": t_l1_2}]}
    r_tea_short = v.verify_notary_act(act0, None, clean(ch), log_ctx=log_ctx_tea_short, trusted_epoch_anchor=tea_l1_term)
    r_tea_full = v.verify_notary_act(act0, None, clean(ch), log_ctx=log_ctx_full, trusted_epoch_anchor=tea_l1_term)
    print(f"H4-05(3) Neg ctrl WITHOUT TEA (baseline):     {r_no_tea.verdict} {r_no_tea.refusal_code}")
    print(f"H4-05(3) WITH TEA (short predecessor_chain):  {r_tea_short.verdict} {r_tea_short.refusal_code}")
    print(f"H4-05(3) WITH TEA (full predecessor_chain):   {r_tea_full.verdict} {r_tea_full.refusal_code}")
    assert r_no_tea.verdict == "ADMIT", r_no_tea
    assert r_tea_short.verdict == "REFUSE" and r_tea_short.refusal_code == "CHAIN_FRAME_INVALID", r_tea_short
    assert r_tea_full.verdict == "REFUSE" and r_tea_full.refusal_code == "CHAIN_FRAME_INVALID", r_tea_full

    # ==================== PART 3: H4-05(4) Non-terminal TEA.seq + 2 bypasses R22-4 F-07 ====================
    ch_t2 = make_chain(GEN)
    ko_t2, kn_t2, ks_t2 = kp("f23-h54-o"), kp("f23-h54-n"), kp("f23-h54-s")
    reg_t2 = {"txid": h32("f23-h54-reg"), "vout": 0}
    add_name(ch_t2, "id/t2", reg_t2, ko_t2, {"link": {"notary": kn_t2["xonly"]}})
    iss_t2 = {"name": "id/t2", "owner_policy": ko_t2["pol"], "registration": reg_t2, "role_policy": {"m": 1, "pks": [kn_t2["xonly"]]}}
    gt2 = h32("f23-h54-g")
    add_tx(ch_t2, gt2, 749650, {"0": {"script_pubkey_hex": ks_t2["spk"], "value_sat": 1000}})
    gt2_op = {"txid": gt2, "vout": 0}
    lid_t2 = sl.compute_log_id("main", GEN, "notary", "id/t2", reg_t2, gt2_op)
    p_t2_1 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": gt2_op,
        "issuer": iss_t2,
        "log_id": lid_t2,
        "network": "main",
        "next_log_policy": ks_t2["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": gt2_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_t2_1 = sl.sign_envelope(p_t2_1, [kn_t2["sk"]])
    t_t2_1 = h32("f23-h54-cp1")
    ch_t2["txs"][gt2]["outputs"]["0"]["spent_by_txid"] = t_t2_1
    add_tx(
        ch_t2,
        t_t2_1,
        749655,
        {"1": {"script_pubkey_hex": ks_t2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_t2, gt2, 0, key=ks_t2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_t2_1)).hex(),
    )
    tea_t2 = {
        "checkpoint_state_id": sl.checkpoint_state_id(p_t2_1),
        "checkpoint_txid": t_t2_1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": gt2_op,
        "issuer_name": "id/t2",
        "issuer_registration": reg_t2,
        "log_id": lid_t2,
        "next_log_policy": ks_t2["pol"],
        "next_log_vout": 1,
        "root_log_id": lid_t2,
        "seq": 1,
        "terminal": False,
    }
    # Forged cp_2 (TEA.seq + 1) with bogus prev_checkpoint_id and bogus checkpoints_root
    p_t2_2 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": h32("FAKE-CR-2"),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": gt2_op,
        "issuer": iss_t2,
        "log_id": lid_t2,
        "network": "main",
        "next_log_policy": ks_t2["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": h32("FAKE-SID-1"),
        "prev_log_outpoint": {"txid": t_t2_1, "vout": 1},
        "role": "notary",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_t2_2 = sl.sign_envelope(p_t2_2, [kn_t2["sk"]])
    t_t2_2 = h32("f23-h54-cp2")
    ch_t2["txs"][t_t2_1]["outputs"]["1"]["spent_by_txid"] = t_t2_2
    add_tx(
        ch_t2,
        t_t2_2,
        749660,
        {"1": {"script_pubkey_hex": ks_t2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_t2, t_t2_1, 1, key=ks_t2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_t2_2)).hex(),
    )
    r_t2_cp2 = v.verify_log_checkpoint(cp_t2_2, t_t2_2, clean(ch_t2), trusted_epoch_anchor=tea_t2, is_head=False)

    # Forged cp_3 (TEA.seq + 2, spending cp_2:1) with bogus checkpoints_root -> ADMIT!
    p_t2_3 = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": h32("FAKE-CR-3"),
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": gt2_op,
        "issuer": iss_t2,
        "log_id": lid_t2,
        "network": "main",
        "next_log_policy": ks_t2["pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": sl.checkpoint_state_id(p_t2_2),
        "prev_log_outpoint": {"txid": t_t2_2, "vout": 1},
        "role": "notary",
        "seq": 3,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_t2_3 = sl.sign_envelope(p_t2_3, [kn_t2["sk"]])
    t_t2_3 = h32("f23-h54-cp3")
    ch_t2["txs"][t_t2_2]["outputs"]["1"]["spent_by_txid"] = t_t2_3
    add_tx(
        ch_t2,
        t_t2_3,
        749665,
        {"1": {"script_pubkey_hex": ks_t2["spk"], "value_sat": 1000}},
        inputs=[winp(ch_t2, t_t2_2, 1, key=ks_t2)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_t2_3)).hex(),
    )
    r_t2_cp3 = v.verify_log_checkpoint(cp_t2_3, t_t2_3, clean(ch_t2), trusted_epoch_anchor=tea_t2)
    print(f"H4-05(4) Neg ctrl TEA+1 forged cp_2: {r_t2_cp2.verdict} {r_t2_cp2.refusal_code}")
    print(f"H4-05(4) TEA+2 forged cp_3 (BYPASS): {r_t2_cp3.verdict} {r_t2_cp3.refusal_code}")
    assert r_t2_cp2.verdict == "REFUSE" and r_t2_cp2.refusal_code == "LOG_COMPROMISED", r_t2_cp2
    assert r_t2_cp3.verdict == "ADMIT", r_t2_cp3

    print("PASS: poc_23_tea_log_root_history_and_seq2_bugs")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""PoC for H-42 [HIGH] — Class II (Confirmed Spec-Only Contradiction & Clean-Room Divergence):
Demonstrates empirically against unmodified bff37882:
  1. Direct SPEC-05 §6 L164 vs. L162(ii) contradiction:
     - Direct verify_log_checkpoint(L_2, predecessor_chain=[L_1_term, L_0_term], TEA=L_2)
       REFUSES CHAIN_FRAME_INVALID (strict stop-at-TEA per L164).
     - Yet cold verify_credential(..., head_checkpoint=L_2, cp_item=L_0, predecessor_chain=[L_1_term, L_0_term], TEA=L_2)
       ADMITS in tools/ ONLY via undocumented _split_predecessor_chain_at_tea() (L11903-11925),
       while rejecting trailing junk after L_0_term!
  2. Undefined anchor_target_cp in L162(i) for non-terminal TEA on L_0 with head_checkpoint on L_1:
     - For cp_item == L_0 seq=2 (== TEA.seq), tools/ sets anchor_target_cp = L_0_term (seq=4),
       REFUSING when checkpoints_proof is omitted and ADMITTING only when checkpoints_proof targets L_0_term (tree_size=3).
  3. L162(i) cp_item.seq == TEA.seq fast-path omits explicit Witness Profile W & operator_min_depth prose,
     yet tools/ enforces both (CHAIN_TX_CONSTRUCTION / CHAIN_DEPTH_INSUFFICIENT).
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-H42:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-H42-h:{label}".encode("utf-8")).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): (now - 300) - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fund_k = _kp("funder")
    fund_txid = _h32("fund-tx")
    return {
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
                "block_hash": _bh(tip_h - 2999),
                "block_time": btimes[str(tip_h - 2999)],
                "confirmed_height": tip_h - 2999,
                "outputs": {"0": {"script_pubkey_hex": fund_k["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": fund_txid,
        "_fund_k": fund_k,
    }


def _w_input(
    ch: dict[str, Any], prev_txid: str | None = None, prev_vout: int = 0, *, key_info: dict[str, Any] | None = None
) -> dict[str, Any]:
    ptx = prev_txid or ch["_fund_txid"]
    ki = key_info or ch["_fund_k"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"]
    )


def _add_tx(
    ch: dict[str, Any],
    txid: str,
    h: int,
    outputs: dict[str, Any],
    *,
    inputs: list[dict[str, Any]] | None = None,
    opreturn_hex: str | None = None,
) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_input(ch)],
        "outputs": outs,
    }


def _add_name(
    ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any]
) -> dict[str, Any]:
    rec = sv.make_name_history(name, reg, owner_pol, val_obj, first_height=748000, update_height=748100)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def _clean_ch(ch: dict[str, Any]) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    v = sv.Tier1Verifier(operator_min_depth=6, enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = _make_chain(tip_h=750000)

    k_own, k_cred, k_seal, k_sub = _kp("own"), _kp("cred"), _kp("seal"), _kp("subj")
    i_reg = {"txid": _h32("iss-fu"), "vout": 0}
    _add_name(ch, "id/issuer", i_reg, k_own["owner_pol"], {"link": {"cred": k_cred["xonly"]}})
    iss_pin = {
        "name": "id/issuer",
        "owner_policy": k_own["owner_pol"],
        "registration": i_reg,
        "role_policy": {"m": 1, "pks": [k_cred["xonly"]]},
    }

    def _anchor(p: dict[str, Any], txid: str, h: int, prev_tx: str, prev_vout: int) -> tuple[dict[str, Any], str]:
        env = sl.sign_envelope(p, [k_cred["sk"]])
        ch["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = txid
        _add_tx(
            ch, txid, h,
            {"1": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[_w_input(ch, prev_tx, prev_vout, key_info=k_seal)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        )
        return env, sl.checkpoint_state_id(p)

    # Build 3-epoch lineage L_0 (seq 1..3, term at 3) -> L_1 (seq 1, term) -> L_2 (seq 1..2)
    gen0_tx = _h32("l0-gen")
    _add_tx(ch, gen0_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}})
    gen0_op = {"txid": gen0_tx, "vout": 0}
    lid0 = sl.compute_log_id("main", GENESIS, "cred", "id/issuer", i_reg, gen0_op)

    # Historical credential issued in L_0 seq=2!
    cred_l0 = sl.sign_envelope(
        {
            "claims": {"degree": "bs"},
            "credential_kind": "subject-claim",
            "genesis": GENESIS,
            "issued_at": ch["block_times"]["749010"],
            "issuer": iss_pin,
            "lifecycle": "log_tracked",
            "log_id": lid0,
            "network": "main",
            "not_before_height": 749000,
            "subject": {"key": k_sub["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        },
        [k_cred["sk"]],
    )
    cred_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_l0))
    broot_c, bpfs_c = sl.build_log_batch_root([cred_leaf])

    l0_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen0_op, "issuer": iss_pin, "log_id": lid0, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gen0_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l0_tx1 = _h32("l0-tx1")
    l0_cp1, l0_s1 = _anchor(l0_cp1_p, l0_tx1, 749000, gen0_tx, 0)
    l0_c1 = sl.ckpt_leaf(1, l0_s1)

    l0_cp2_p = {
        "batch_count": 1, "batch_root": broot_c, "checkpoints_root": sl.rfc9162_mth([l0_c1]).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen0_op, "issuer": iss_pin, "log_id": lid0, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_checkpoint_id": l0_s1,
        "prev_log_outpoint": {"txid": l0_tx1, "vout": 1}, "role": "cred", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    l0_tx2 = _h32("l0-tx2")
    l0_cp2, l0_s2 = _anchor(l0_cp2_p, l0_tx2, 749010, l0_tx1, 1)
    l0_c2 = sl.ckpt_leaf(2, l0_s2)

    l0_cp3_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([l0_c1, l0_c2]).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen0_op, "handover_next_policy": k_seal["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": lid0, "network": "main", "prev_checkpoint_id": l0_s2,
        "prev_log_outpoint": {"txid": l0_tx2, "vout": 1}, "role": "cred", "seq": 3, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    l0_tx3 = _h32("l0-tx3-term")
    l0_cp3, _ = _anchor(l0_cp3_p, l0_tx3, 749020, l0_tx2, 1)

    # L_1 (seq=1 terminal handover)
    gen1_op = {"txid": l0_tx3, "vout": 1}
    lid1 = sl.compute_log_id(
        "main", GENESIS, "cred", "id/issuer", i_reg, gen1_op,
        predecessor_log_id=lid0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l1_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen1_op, "handover_next_policy": k_seal["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": lid1, "network": "main", "predecessor_log_id": lid0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": gen1_op,
        "role": "cred", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    l1_tx1 = _h32("l1-tx1-term")
    l1_cp1, _ = _anchor(l1_cp1_p, l1_tx1, 749030, l0_tx3, 1)

    # L_2 (seq=1, seq=2)
    gen2_op = {"txid": l1_tx1, "vout": 1}
    lid2 = sl.compute_log_id(
        "main", GENESIS, "cred", "id/issuer", i_reg, gen2_op,
        predecessor_log_id=lid1, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l2_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen2_op, "issuer": iss_pin, "log_id": lid2, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "predecessor_log_id": lid1,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": gen2_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l2_tx1 = _h32("l2-tx1")
    l2_cp1, l2_s1 = _anchor(l2_cp1_p, l2_tx1, 749040, l1_tx1, 1)
    l2_c1 = sl.ckpt_leaf(1, l2_s1)

    l2_cp2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([l2_c1]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen2_op, "issuer": iss_pin, "log_id": lid2, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "predecessor_log_id": lid1,
        "prev_checkpoint_id": l2_s1, "prev_log_outpoint": {"txid": l2_tx1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l2_tx2 = _h32("l2-tx2")
    l2_cp2, _ = _anchor(l2_cp2_p, l2_tx2, 749050, l2_tx1, 1)

    tea_l2 = {
        "ancestor_log_ids": [lid0, lid1],
        "checkpoint_state_id": l2_s1,
        "checkpoint_txid": l2_tx1,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": gen2_op,
        "issuer_name": "id/issuer",
        "issuer_registration": i_reg,
        "log_id": lid2,
        "log_root_height": 749000,
        "next_log_policy": k_seal["owner_pol"],
        "next_log_vout": 1,
        "predecessor_log_id": lid1,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": lid0,
        "seq": 1,
        "terminal": False,
    }

    # PART 1 (Class II spec contradiction L164 vs L162(ii)):
    # Direct verify_log_checkpoint enforces L164 strict stop-at-TEA -> REFUSES [L_1_term, L_0_term]!
    r_direct_l164 = v.verify_log_checkpoint(
        l2_cp2, l2_tx2, _clean_ch(ch),
        predecessor_chain=[{"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1}, {"checkpoint": l0_cp3, "checkpoint_txid": l0_tx3}],
        trusted_epoch_anchor=tea_l2,
    )
    assert (r_direct_l164.verdict, r_direct_l164.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_direct_l164

    # Yet cold verify_credential with the EXACT SAME predecessor_chain=[L_1_term, L_0_term] ADMITS
    # ONLY because tools/ runs undocumented _split_predecessor_chain_at_tea() before verify_log_checkpoint!
    dkey = f"cred:{sl.object_id(cred_l0['payload'])}|*"
    l0_cpr = sl.rfc9162_inclusion_proof([l0_c1, l0_c2], 1)  # proves L_0 seq=2 inside L_0_term (seq=3)
    log_ctx_pre_tea = {
        "batch_proof": bpfs_c[cred_leaf],
        "checkpoint": l0_cp2,
        "checkpoint_txid": l0_tx2,
        "checkpoints_proof": l0_cpr,
        "head_checkpoint": l2_cp2,
        "head_checkpoint_txid": l2_tx2,
        "predecessor_chain": [
            {"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1},
            {"checkpoint": l0_cp3, "checkpoint_txid": l0_tx3},
        ],
        "smt_proof": sl.smt_prove({}, dkey),
    }
    r_cred_split = v.verify_credential(cred_l0, None, _clean_ch(ch), log_ctx=log_ctx_pre_tea, trusted_epoch_anchor=tea_l2)
    assert r_cred_split.verdict == "ADMIT", r_cred_split
    # Negative control: omitting predecessor_chain on cold verifier REFUSES, and trailing junk after L_0_term REFUSES!
    r_cred_no_pc = v.verify_credential(
        cred_l0, None, _clean_ch(ch),
        log_ctx={k: val for k, val in log_ctx_pre_tea.items() if k != "predecessor_chain"},
        trusted_epoch_anchor=tea_l2,
    )
    assert r_cred_no_pc.verdict == "REFUSE", r_cred_no_pc
    r_cred_junk = v.verify_credential(
        cred_l0, None, _clean_ch(ch),
        log_ctx={**log_ctx_pre_tea, "predecessor_chain": log_ctx_pre_tea["predecessor_chain"] + [{"checkpoint": l0_cp3, "checkpoint_txid": l0_tx3}]},
        trusted_epoch_anchor=tea_l2,
    )
    assert r_cred_junk.verdict == "REFUSE", r_cred_junk
    print("[PASS] H-42 Part 1 (CLASS II SPEC CONTRADICTION): Direct verify_log_checkpoint REFUSES [L_1, L_0] per L164, while cold verify_credential ADMITS via undocumented _split_predecessor_chain_at_tea()!")

    # PART 2 (Class II undefined anchor_target_cp across handover for non-terminal TEA):
    # Pin non-terminal TEA at L_0 seq=2 (== cp_item!), head_checkpoint at L_1 seq=1 (non-terminal chain view)!
    ch_l1_head = copy.deepcopy(ch)
    del ch_l1_head["txs"][l2_tx1]
    del ch_l1_head["txs"][l2_tx2]
    del ch_l1_head["txs"][l1_tx1]["outputs"]["1"]["spent_by_txid"]
    tea_l0_nt = {
        "checkpoint_state_id": l0_s2,
        "checkpoint_txid": l0_tx2,
        "checkpoints_root": l0_cp2_p["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": gen0_op,
        "issuer_name": "id/issuer",
        "issuer_registration": i_reg,
        "log_id": lid0,
        "log_root_height": 749000,
        "next_log_policy": k_seal["owner_pol"],
        "next_log_vout": 1,
        "root_log_id": lid0,
        "seq": 2,
        "terminal": False,
    }
    # Omitting checkpoints_proof (valid if clean-room picks anchor_target_cp = TEA since cp_item.seq == TEA.seq) REFUSES in tools/!
    ctx_no_cpr = {
        "batch_proof": bpfs_c[cred_leaf],
        "checkpoint": l0_cp2,
        "checkpoint_txid": l0_tx2,
        "head_checkpoint": l1_cp1,
        "head_checkpoint_txid": l1_tx1,
        "predecessor_chain": [{"checkpoint": l0_cp3, "checkpoint_txid": l0_tx3}],
        "smt_proof": sl.smt_prove({}, dkey),
    }
    r_no_cpr = v.verify_credential(cred_l0, None, _clean_ch(ch_l1_head), log_ctx=ctx_no_cpr, trusted_epoch_anchor=tea_l0_nt)
    assert (r_no_cpr.verdict, r_no_cpr.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_no_cpr
    # Supplying checkpoints_proof into L_0_term (tree_size=2) ADMITS in tools/!
    r_with_cpr = v.verify_credential(
        cred_l0, None, _clean_ch(ch_l1_head), log_ctx={**ctx_no_cpr, "checkpoints_proof": l0_cpr}, trusted_epoch_anchor=tea_l0_nt
    )
    assert r_with_cpr.verdict == "ADMIT", r_with_cpr
    print("[PASS] H-42 Part 2 (CLASS II SPEC GAP): Non-terminal TEA (L_0 seq=2) + L_1 head: omitting checkpoints_proof REFUSES (tools/ requires anchor_target_cp=L_0_term, undefined in L162)!")

    # PART 3 (Class II spec omission): cp_item.seq == TEA.seq fast-path with non-Profile-W or shallow cp_item_tx
    ch_bad_w = copy.deepcopy(ch_l1_head)
    ch_bad_w["txs"][l0_tx2]["inputs"] = [{"prev_txid": l0_tx1, "prev_vout": 1, "script_sig_hex": "deadbeef"}]
    r_bad_w = v.verify_log_checkpoint(l0_cp2, l0_tx2, _clean_ch(ch_bad_w), is_head=False, trusted_epoch_anchor=tea_l0_nt)
    assert (r_bad_w.verdict, r_bad_w.refusal_code) == ("REFUSE", "CHAIN_TX_CONSTRUCTION"), r_bad_w
    ch_shallow = copy.deepcopy(ch_l1_head)
    ch_shallow["txs"][l0_tx2]["confirmed_height"] = 750000  # depth 1 < operator_min_depth=6
    ch_shallow["txs"][l0_tx2]["block_hash"] = _bh(750000)
    r_sh = v.verify_log_checkpoint(l0_cp2, l0_tx2, _clean_ch(ch_shallow), is_head=False, trusted_epoch_anchor=tea_l0_nt)
    assert (r_sh.verdict, r_sh.refusal_code) == ("REFUSE", "CHAIN_DEPTH_INSUFFICIENT"), r_sh
    print("[PASS] H-42 Part 3 (CLASS II SPEC OMISSION): tools/ enforces Witness Profile W (CHAIN_TX_CONSTRUCTION) & operator_min_depth (CHAIN_DEPTH_INSUFFICIENT) on cp_item.seq == TEA.seq, though L162 prose omits both!")
    print("ALL H-42 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()

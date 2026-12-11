#!/usr/bin/env python3
"""PoC for S4-NEW2 [MEDIUM-HIGH] — Class I (Brand-New White-Box Impl Bug):
_split_predecessor_chain_at_tea (tools/seallink_verifier.py L11903-11925) fails
to split a warm-handover pre-TEA predecessor_chain when TrustedEpochAnchor has
terminal == False!

Exact root cause in tools/seallink_verifier.py:
  - L11919: `if tea.get("terminal") is True and isinstance(tea.get("predecessor_log_id"), str):`
  - Lineage: L_0 (cred in seq=1, term seq=2) -> L_1 (term seq=1) -> L_2 (seq=1 non-terminal TEA, seq=2 term) -> L_3 (seq=1).
  - Verifier is warm on L_2_term (journal.log_heads[L_2] persisted terminal=True, tea_verified_at=TEA.sid).
  - Presenter verifies historical L_0 credential with head_checkpoint = L_3 seq=1 and
    pre-TEA suffix predecessor_chain = [L_1_term, L_0_term] (omitting already-warm L_2_term,
    which is mandatory once >64 warm handovers accrue above TEA!).
  - Because tea["terminal"] is False, L11919 skips splitting at tea["predecessor_log_id"] == L_1,
    leaving head_pred_chain = [L_1_term, L_0_term] -> verify_log_checkpoint(L_3) fails matching
    L_1_term against L_3.predecessor_log_id == L_2 -> REFUSE CHAIN_FRAME_INVALID!
  - Negative control: Flipping ONLY TEA to terminal=True at L_2_term with the EXACT SAME
    warm journal, head_checkpoint = L_3 seq=1, and predecessor_chain = [L_1_term, L_0_term]
    returns ADMIT!
"""
from __future__ import annotations

import copy
from typing import Any

import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available() is True, "Strict Draft 2020-12 jsonschema MUST be enabled"

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-S4-NEW2:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-S4-NEW2-h:{label}".encode("utf-8")).hex()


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
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ch = _make_chain(tip_h=750000)

    k_own, k_cred, k_seal, k_sub = _kp("own"), _kp("cred"), _kp("seal"), _kp("sub")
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

    # Lineage: L_0 (seq=1 cred, seq=2 term) -> L_1 (seq=1 term) -> L_2 (seq=1 non-term, seq=2 term) -> L_3 (seq=1)
    gen0_tx = _h32("l0-gen")
    _add_tx(ch, gen0_tx, 748900, {"0": {"script_pubkey_hex": k_seal["p2wpkh_spk"], "value_sat": 1000}})
    gen0_op = {"txid": gen0_tx, "vout": 0}
    lid0 = sl.compute_log_id("main", GENESIS, "cred", "id/issuer", i_reg, gen0_op)

    cred_l0 = sl.sign_envelope(
        {
            "claims": {"degree": "ms"},
            "credential_kind": "subject-claim",
            "genesis": GENESIS,
            "issued_at": ch["block_times"]["749000"],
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
    cleaf = sl.log_entry_digest(0x01, sl.content_addr(cred_l0))
    cbroot, cbpfs = sl.build_log_batch_root([cleaf])

    l0_cp1_p = {
        "batch_count": 1, "batch_root": cbroot, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen0_op, "issuer": iss_pin, "log_id": lid0, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gen0_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l0_tx1 = _h32("l0-tx1")
    l0_cp1, l0_s1 = _anchor(l0_cp1_p, l0_tx1, 749000, gen0_tx, 0)
    l0_c1 = sl.ckpt_leaf(1, l0_s1)

    l0_cp2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([l0_c1]).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen0_op, "handover_next_policy": k_seal["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": lid0, "network": "main", "prev_checkpoint_id": l0_s1,
        "prev_log_outpoint": {"txid": l0_tx1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    l0_tx2 = _h32("l0-tx2-term")
    l0_cp2, _ = _anchor(l0_cp2_p, l0_tx2, 749010, l0_tx1, 1)

    # L_1 (seq=1 term)
    gen1_op = {"txid": l0_tx2, "vout": 1}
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
    l1_cp1, _ = _anchor(l1_cp1_p, l1_tx1, 749020, l0_tx2, 1)

    # L_2 (seq=1 non-terminal, seq=2 terminal)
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
    l2_cp1, l2_s1 = _anchor(l2_cp1_p, l2_tx1, 749030, l1_tx1, 1)
    l2_c1 = sl.ckpt_leaf(1, l2_s1)

    l2_cp2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([l2_c1]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen2_op, "handover_next_policy": k_seal["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": lid2, "network": "main", "predecessor_log_id": lid1,
        "prev_checkpoint_id": l2_s1,
        "prev_log_outpoint": {"txid": l2_tx1, "vout": 1}, "role": "cred", "seq": 2, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    l2_tx2 = _h32("l2-tx2-term")
    l2_cp2, l2_s2 = _anchor(l2_cp2_p, l2_tx2, 749040, l2_tx1, 1)

    # Snapshot chain BEFORE L_3 confirms so verifier can realistically warm up on L_2_term!
    ch_before_l3 = copy.deepcopy(ch)

    # L_3 (seq=1 active head)
    gen3_op = {"txid": l2_tx2, "vout": 1}
    lid3 = sl.compute_log_id(
        "main", GENESIS, "cred", "id/issuer", i_reg, gen3_op,
        predecessor_log_id=lid2, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    l3_cp1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen3_op, "issuer": iss_pin, "log_id": lid3, "network": "main",
        "next_log_policy": k_seal["owner_pol"], "next_log_vout": 1, "predecessor_log_id": lid2,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": gen3_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    l3_tx1 = _h32("l3-tx1")
    l3_cp1, _ = _anchor(l3_cp1_p, l3_tx1, 749050, l2_tx2, 1)

    # Two TEAs at L_2 differing ONLY in non-terminal (seq=1) vs terminal (seq=2):
    tea_l2_nt = {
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
    tea_l2_term = {
        "ancestor_log_ids": [lid0, lid1],
        "checkpoint_state_id": l2_s2,
        "checkpoint_txid": l2_tx2,
        "checkpoints_root": l2_cp2_p["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": gen2_op,
        "handover_next_policy": k_seal["owner_pol"],
        "handover_next_vout": 1,
        "issuer_name": "id/issuer",
        "issuer_registration": i_reg,
        "log_id": lid2,
        "log_root_height": 749000,
        "predecessor_log_id": lid1,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": lid0,
        "seq": 2,
        "terminal": True,
    }

    # Build shared pre-TEA log_context for cred_l0 using head=L_3 and warm pre-TEA suffix [L_1_term, L_0_term]
    dkey = f"cred:{sl.object_id(cred_l0['payload'])}|*"
    l0_cp_inc = sl.rfc9162_inclusion_proof([l0_c1], 0)
    pre_tea_suffix = [
        {"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1},
        {"checkpoint": l0_cp2, "checkpoint_txid": l0_tx2},
    ]
    log_ctx_warm = {
        "batch_proof": cbpfs[cleaf],
        "checkpoint": l0_cp1,
        "checkpoint_txid": l0_tx1,
        "checkpoints_proof": l0_cp_inc,
        "head_checkpoint": l3_cp1,
        "head_checkpoint_txid": l3_tx1,
        "predecessor_chain": pre_tea_suffix,
        "smt_proof": sl.smt_prove({}, dkey),
    }

    # =========================================================================
    # POSITIVE BUG: Warm journal on L_2_term + non-terminal TEA at L_2 seq=1
    # =========================================================================
    j_nt = sv.FencedJournal(_h32("j-nt"), chain_scope=("main", GENESIS))
    # First warm j_nt to L_2_term (seq=2) at t_1 (before L_3 confirms) under tea_l2_nt (ADMITS cleanly!)
    assert v.verify_log_checkpoint(
        l2_cp2, l2_tx2, _clean_ch(ch_before_l3), prev_cp_env=l2_cp1, prev_cp_txid=l2_tx1,
        journal=j_nt, trusted_epoch_anchor=tea_l2_nt,
    ).verdict == "ADMIT"
    assert j_nt.log_heads[lid2]["terminal"] is True and j_nt.log_heads[lid2]["tea_verified_at"] == l2_s1
    # Sanity: L_3 itself verifies cleanly against warm L_2_term with predecessor_chain=None under tea_l2_nt!
    j_nt_probe = copy.deepcopy(j_nt)
    assert v.verify_log_checkpoint(
        l3_cp1, l3_tx1, _clean_ch(ch), journal=j_nt_probe, trusted_epoch_anchor=tea_l2_nt,
    ).verdict == "ADMIT"

    # Now verify historical L_0 credential with warm pre-TEA suffix [L_1_term, L_0_term] under tea_l2_nt:
    # _split_predecessor_chain_at_tea L11919 fails because tea_l2_nt["terminal"] is False -> REFUSE CHAIN_FRAME_INVALID!
    r_bug = v.verify_credential(
        cred_l0, None, _clean_ch(ch), journal=j_nt, log_ctx=log_ctx_warm, trusted_epoch_anchor=tea_l2_nt,
    )
    assert (r_bug.verdict, r_bug.refusal_code) == ("REFUSE", "CHAIN_FRAME_INVALID"), r_bug

    # =========================================================================
    # NEGATIVE CONTROL: Identical warm journal on L_2_term, identical head=L_3,
    # identical predecessor_chain=[L_1_term, L_0_term], with terminal TEA at L_2_term -> ADMIT!
    # =========================================================================
    j_term = sv.FencedJournal(_h32("j-term"), chain_scope=("main", GENESIS))
    assert v.verify_log_checkpoint(
        l2_cp2, l2_tx2, _clean_ch(ch_before_l3), journal=j_term, trusted_epoch_anchor=tea_l2_term,
    ).verdict == "ADMIT"
    r_ctrl = v.verify_credential(
        cred_l0, None, _clean_ch(ch), journal=j_term, log_ctx=log_ctx_warm, trusted_epoch_anchor=tea_l2_term,
    )
    assert r_ctrl.verdict == "ADMIT", f"Expected terminal TEA negative control ADMIT, got {r_ctrl}"

    print(
        "[PASS] S4-NEW2 (CLASS I IMPL BUG + NEG CONTROL): Warm L_2_term + head=L_3 + pre-TEA suffix [L_1_term, L_0_term] "
        "REFUSED CHAIN_FRAME_INVALID under non-terminal TEA at L_2 (L11919 requires tea.terminal is True), "
        "while IDENTICAL call ADMITTED under terminal TEA at L_2!"
    )
    print("ALL S4-NEW2 ASSERTIONS PASSED.")


if __name__ == "__main__":
    main()

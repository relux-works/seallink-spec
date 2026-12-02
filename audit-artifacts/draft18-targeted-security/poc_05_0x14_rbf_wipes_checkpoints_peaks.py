#!/usr/bin/env python3
"""PoC 05 (HIGH): Honest RBF wipes persisted checkpoints_peaks[] -> forged checkpoints_root admitted,
plus unvalidated persisted checkpoints_peaks[] causes false LOG_COMPROMISED DoS.

Target: tools/seallink_verifier.py:8284-8291, 8189-8196, 1299-1300
Ref:    SPEC-05 §6 / D18-DEC-3

Demonstrates TWO defects in draft.18's O(log N) checkpoints_peaks[] persistence:
  1. Honest RBF at non-power-of-two tree_size (e.g. seq=4, tree_size=3, popcount=2) wipes
     `checkpoints_peaks` to `[]` (L8291) instead of preserving `ex_head["checkpoints_peaks"]`!
     On the very next checkpoint (seq=5), L8190 checks `len(ex_peaks) == prev_sz.bit_count()`
     (`0 != 2`), SILENTLY SKIPS incremental checkpoints_root verification, ADMITS an operator's
     completely forged `checkpoints_root` (0xdead...), AND poisons persisted
     `checkpoints_peaks = [forged_root]` (since 5 - 1 = 4 is a power of 2)!
  2. Neither FencedJournal.append("log-head") nor verify_log_checkpoint validates that
     `rfc9162_root_from_peaks(ex_peaks, prev_sz) == ex_head["checkpoints_root"]`. A corrupted
     or tampered peak list of matching popcount causes an honest next checkpoint to trigger
     permanent `LOG_COMPROMISED` closure.

Exit code 0 iff BOTH defects AND negative controls reproduce cleanly.
"""

from __future__ import annotations

import copy
import sys

from _audit_helpers import MAIN_GENESIS, add_name, add_tx, clean_ch, h32, kp, make_chain, make_verifier, sl, sv, w_input


def main() -> int:
    ch = make_chain(tip_h=750500)
    k_o, k_n, k_s = kp("c05-own"), kp("c05-notary"), kp("c05-seal")
    l_reg = {"txid": h32("c05-fu"), "vout": 0}
    l_pin = {"name": "id/notary", "owner_policy": k_o["owner_pol"], "registration": l_reg}
    add_name(ch, "id/notary", l_reg, k_o["owner_pol"], {"link": {"notary": k_n["xonly"]}}, first_h=748000, upd_h=748100)

    gen_tx = h32("c05-gen")
    gen_op = {"txid": gen_tx, "vout": 0}
    add_tx(ch, gen_tx, 749000, {"0": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}})
    lid = sl.compute_log_id("main", MAIN_GENESIS, "notary", "id/notary", l_reg, gen_op)

    v = make_verifier()
    j = sv.FencedJournal(h32("c05-j"), chain_scope=("main", MAIN_GENESIS))

    # Build honest checkpoints seq = 1, 2, 3, 4
    leaves: list[bytes] = []
    prev_tx = gen_tx
    prev_vout = 0
    prev_sid: str | None = None
    cps: dict[int, tuple[dict, str, str]] = {}
    ch_snap_at_3: dict | None = None

    for seq in range(1, 5):
        cp_root = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
        p = {
            "batch_count": 0,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": cp_root,
            "cumulative_entries_count": 0,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": MAIN_GENESIS,
            "genesis_seal_outpoint": gen_op,
            "issuer": l_pin,
            "log_id": lid,
            "network": "main",
            "next_log_policy": k_s["owner_pol"],
            "next_log_vout": 1,
            "prev_log_outpoint": {"txid": prev_tx, "vout": prev_vout},
            "role": "notary",
            "seq": seq,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if prev_sid is not None:
            p["prev_checkpoint_id"] = prev_sid
        env = sl.sign_envelope(p, [k_n["sk"]])
        sid = sl.checkpoint_state_id(p)
        txid = h32(f"c05-cp{seq}")
        ch["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = txid
        add_tx(
            ch,
            txid,
            749000 + seq * 10,
            {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[w_input(ch, prev_tx, prev_vout, key_info=k_s)],
            opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
        )
        r = v.verify_log_checkpoint(env, txid, clean_ch(ch), journal=j)
        assert r.verdict == "ADMIT", (seq, r)
        cps[seq] = (env, txid, sid)
        leaves.append(sl.ckpt_leaf(seq, sid))
        prev_tx, prev_vout, prev_sid = txid, 1, sid
        if seq == 3:
            ch_snap_at_3 = copy.deepcopy(ch)

    assert ch_snap_at_3 is not None
    assert len(j.log_heads[lid]["checkpoints_peaks"]) == 2, j.log_heads[lid]["checkpoints_peaks"]

    # Snapshot journal BEFORE honest RBF for negative control
    j_no_rbf = copy.deepcopy(j)
    ch_no_rbf = copy.deepcopy(ch)

    # Honest same-seq RBF/reorg at seq=4: identical checkpoint_state_id, new txid/block_hash
    j.log_heads[lid]["block_hash"] = h32("orphaned-block-seq4")
    cp3_env, cp3_tx, cp3_sid = cps[3]
    cp4_env, cp4_tx_old, cp4_sid = cps[4]
    ch_rbf = copy.deepcopy(ch_snap_at_3)
    cp4_tx_rbf = h32("c05-cp4-rbf")
    ch_rbf["txs"][cp3_tx]["outputs"]["1"]["spent_by_txid"] = cp4_tx_rbf
    add_tx(
        ch_rbf,
        cp4_tx_rbf,
        749041,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch_rbf, cp3_tx, 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp4_env)).hex(),
    )
    r_rbf = v.verify_log_checkpoint(cp4_env, cp4_tx_rbf, clean_ch(ch_rbf), journal=j)
    assert r_rbf.verdict == "ADMIT", r_rbf
    peaks_after_rbf = j.log_heads[lid]["checkpoints_peaks"]
    print(f"[POS-1A] Honest RBF at seq=4 wiped checkpoints_peaks: before=2 peaks -> after={peaks_after_rbf!r}")
    assert peaks_after_rbf == [], f"Expected wiped peaks [], got {peaks_after_rbf}"

    # Malicious operator now emits seq=5 with COMPLETELY FORGED checkpoints_root!
    forged_cr = "de" * 32
    cp5_forged_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": forged_cr,  # COMPLETELY FORGED!
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": gen_op,
        "issuer": l_pin,
        "log_id": lid,
        "network": "main",
        "next_log_policy": k_s["owner_pol"],
        "next_log_vout": 1,
        "prev_checkpoint_id": cp4_sid,
        "prev_log_outpoint": {"txid": cp4_tx_rbf, "vout": 1},
        "role": "notary",
        "seq": 5,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp5_forged_env = sl.sign_envelope(cp5_forged_p, [k_n["sk"]])
    cp5_tx = h32("c05-cp5-forged")
    ch_rbf["txs"][cp4_tx_rbf]["outputs"]["1"]["spent_by_txid"] = cp5_tx
    add_tx(
        ch_rbf,
        cp5_tx,
        749050,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch_rbf, cp4_tx_rbf, 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp5_forged_env)).hex(),
    )
    r_forged = v.verify_log_checkpoint(cp5_forged_env, cp5_tx, clean_ch(ch_rbf), journal=j)
    print(f"[POS-1B] seq=5 with FORGED checkpoints_root={forged_cr[:16]}... after seq=4 RBF: verdict={r_forged.verdict}, persisted_peaks={j.log_heads[lid]['checkpoints_peaks']}")
    assert r_forged.verdict == "ADMIT", r_forged
    assert j.log_heads[lid]["checkpoints_peaks"] == [forged_cr], "Poisoned checkpoints_peaks!"

    # NEGATIVE CONTROL 1: Without the RBF at seq=4, the exact same forged checkpoints_root at seq=5 IS CAUGHT -> LOG_COMPROMISED!
    cp5_neg_p = {**cp5_forged_p, "prev_log_outpoint": {"txid": cp4_tx_old, "vout": 1}}
    cp5_neg_env = sl.sign_envelope(cp5_neg_p, [k_n["sk"]])
    cp5_neg_tx = h32("c05-cp5-neg")
    ch_no_rbf["txs"][cp4_tx_old]["outputs"]["1"]["spent_by_txid"] = cp5_neg_tx
    add_tx(
        ch_no_rbf,
        cp5_neg_tx,
        749050,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch_no_rbf, cp4_tx_old, 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp5_neg_env)).hex(),
    )
    r_neg1 = v.verify_log_checkpoint(cp5_neg_env, cp5_neg_tx, clean_ch(ch_no_rbf), journal=j_no_rbf)
    print(f"[NEG-1]  Same forged seq=5 WITHOUT prior seq=4 RBF: verdict={r_neg1.verdict}, refusal={r_neg1.refusal_code}")
    assert r_neg1.verdict == "REFUSE" and r_neg1.refusal_code == "LOG_COMPROMISED", r_neg1

    # POSITIVE CONTROL 2: FencedJournal.append("log-head") accepts inconsistent checkpoints_peaks[] -> honest seq=5 triggers false LOG_COMPROMISED!
    j_corrupt = sv.FencedJournal(h32("c05-j2"), chain_scope=("main", MAIN_GENESIS))
    bad_head = copy.deepcopy(j_no_rbf.log_heads[lid])
    bad_head["checkpoints_peaks"] = ["aa" * 32, "bb" * 32]  # wrong peaks with popcount(3)==2, inconsistent with checkpoints_root!
    j_corrupt.append("log-head", bad_head)  # accepted with ZERO validation!
    honest_cr5 = sl.rfc9162_mth(leaves).hex()
    cp5_honest_p = {**cp5_neg_p, "checkpoints_root": honest_cr5}
    cp5_honest_env = sl.sign_envelope(cp5_honest_p, [k_n["sk"]])
    ch_hon = copy.deepcopy(ch)
    cp5_hon_tx = h32("c05-cp5-honest")
    ch_hon["txs"][cp4_tx_old]["outputs"]["1"]["spent_by_txid"] = cp5_hon_tx
    add_tx(
        ch_hon,
        cp5_hon_tx,
        749050,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(ch_hon, cp4_tx_old, 1, key_info=k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp5_honest_env)).hex(),
    )
    r_corrupt = v.verify_log_checkpoint(cp5_honest_env, cp5_hon_tx, clean_ch(ch_hon), journal=j_corrupt)
    print(f"[POS-2]  Inconsistent persisted checkpoints_peaks[] -> honest seq=5 triggers false refusal={r_corrupt.refusal_code!r}")
    assert r_corrupt.verdict == "REFUSE" and r_corrupt.refusal_code == "LOG_COMPROMISED", r_corrupt

    print("SUCCESS: PoC 05 reproduced RBF checkpoints_peaks wipe + forged checkpoints_root ADMIT + unvalidated peaks DoS.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""PoC C1-13 (F-14 HIGH & F-16 MEDIUM-HIGH, Class I): verify_log_fraud Lineage
log_root_height Drop on Predecessor Epochs & Premature/Swallowed Journal Mutations.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  F-14 (verify_log_fraud:12355 drops lineage fraud_log_root_h on L_1 in L_0->L_1->L_2):
    Root log L_0 begins at h_cp1=20, hands over to L_1 at h=25. Issuer suffers a
    custody break at h_seg=30. L_1 confirms seq=1 (terminal handover) at h=35 and
    hands over to L_2 (seq=1 at h=40, seq=2 at h=45 with Mode-4 fraud: bad
    checkpoints_root!). Post-break owner emits valid 0x0b(role="log_seal", h_c=35)
    at h=50. Because L_0 started at h_cp1=20 < h_seg=30, L_0->L_1->L_2 is a
    pre-break lineage that MUST ignore post-break 0x0b(log_seal)!
    Yet verify_log_fraud:12355 sets `cp_f_root_h = fraud_log_root_h if cp_p["log_id"]
    == log_id else None`, falling back to L_1's own h_cp1=35 >= h_seg=30 ->
    verify_log_fraud FALSELY REFUSES CRED_ISSUER_CLOSED instead of convicting
    LOG_COMPROMISED!
    Negative Control F-14: Removing the post-break 0x0b(log_seal) frame causes
    the exact same fraud proof to convict LOG_COMPROMISED!
  F-16A (verify_log_fraud:12379 premature journal mutation on invalid fraud proof):
    Presenting a NON-CONVICTION / INVALID fraud proof (cp_next honest -> refuses
    CHAIN_FRAME_INVALID) for a log with an active 0x0b(log_seal) freeze STILL
    persists a durable log_seal closure into journal (pos 0 -> 1) before refusing!
  F-16B (verify_cert_entry_proof:15323 premature SEAL_SPENT journal write before
    authenticating stmt_env signature or matching statement_id):
    Passing an arbitrary forged/unsigned stmt_env alongside a valid public
    CertEntryProof whose entry.seal is spent writes closure(subject_kind="seal",
    cause="SEAL_SPENT") into journal (pos 0 -> 1) BEFORE checking statement_id
    or verifying stmt_env's signature!
  F-16C (verify_artifact_ticket:13648-13654 gossip loop swallows JOURNAL_FENCED
    and returns ADMIT on a fenced journal!):
    When a trusted issuer has an active 0x0b break and a schema-valid gossip
    revocation enters lines 13648-13654 while the external CAS witness has been
    fenced (active_write_token revoked right before the gossip closure write),
    verify_issuer_role_at_height returns JOURNAL_FENCED, line 13653 executes
    `continue`, and verify_artifact_ticket returns ADMIT instead of REFUSE
    JOURNAL_FENCED!
"""
import copy
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_TIME = 1_760_000_000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _der_sig() -> str:
    return "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def _upd_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x53])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x75])
        + spk
    ).hex()


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(
        NET,
        GEN,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules={"core", "artifact-notarization"},
    )

    tip_h = 100
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash = _h(f"blk-{tip_h}")
    tip_time = block_times[str(tip_h)]

    # =========================================================================
    # PART 1: F-14 & F-16A — 3-epoch handover L0(h=20) -> L1(h=35) -> L2(h=40,45)
    # with custody break at h_seg=30 and post-break 0x0b(log_seal, h_c=35) at h=50
    # =========================================================================
    k_own1 = _mk_key("c1-13-own1")
    k_own2 = _mk_key("c1-13-own2-postbreak")
    k_rel = _mk_key("c1-13-rel")
    k_l0 = _mk_key("c1-13-log0")
    k_l1 = _mk_key("c1-13-log1")
    k_l2 = _mk_key("c1-13-log2")

    base_tx = _h("c1-13-base")
    reg_tx = _h("c1-13-reg-pub")
    brk_tx = _h("c1-13-custody-break-30")
    tx_0b = _h("c1-13-0x0b-logseal-50")
    g0_tx = _h("c1-13-g0-seal")
    l0_tx1 = _h("c1-13-l0-tx1")
    l1_tx1 = _h("c1-13-l1-tx1")
    l1_tx2 = _h("c1-13-l1-tx2")
    l2_tx1 = _h("c1-13-l2-tx1")
    l2_tx2_fraud = _h("c1-13-l2-tx2-fraud")
    l2_tx2_honest = _h("c1-13-l2-tx2-honest")

    nv_rel = sl.jcs_encode({"link": {"release": k_rel["xpk"]}}).decode()
    fu_spk = _fu_script("id/pub3ep", nv_rel, k_own1["pol"])
    brk_spk = _upd_script("id/pub3ep", nv_rel, k_own2["pol"])
    upd_0b_spk = _upd_script("id/pub3ep", nv_rel, k_own2["pol"])

    iss_pin_orig = {
        "name": "id/pub3ep",
        "owner_policy": k_own1["pol"],
        "registration": {"txid": reg_tx, "vout": 0},
        "role_policy": {"m": 1, "pks": [k_rel["xpk"]]},
    }
    iss_pin_post = {
        "name": "id/pub3ep",
        "owner_policy": k_own2["pol"],
        "registration": {"txid": reg_tx, "vout": 0},
        "role_policy": {"m": 1, "pks": [k_rel["xpk"]]},
    }

    g0_op = {"txid": g0_tx, "vout": 0}
    l0_id = sl.compute_log_id(NET, GEN, "release", "id/pub3ep", {"txid": reg_tx, "vout": 0}, g0_op)
    g1_op = {"txid": l0_tx1, "vout": 1}
    l1_id = sl.compute_log_id(
        NET, GEN, "release", "id/pub3ep", {"txid": reg_tx, "vout": 0}, g1_op,
        predecessor_log_id=l0_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    # Build a genuine LogRevocation rec_a in L1 seq=2's denials_root that L2 seq=2 illegally drops!
    denial_key = f"rel:{_h('trojan-release')}|*"
    rec_a_p = {
        "denial_key": denial_key,
        "genesis": GEN,
        "issued_at": block_times["36"] - 30,
        "issuer": iss_pin_post,
        "log_id": l1_id,
        "network": NET,
        "reason_code": "compromised",
        "role": "release",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    rec_a = sl.sign_envelope(rec_a_p, [k_rel["sk"]])
    rec_a_caddr = sl.content_addr(rec_a)
    l1_smt_root = sl.smt_root({denial_key: rec_a_caddr})
    l1_smt_proof_a = sl.smt_prove({denial_key: rec_a_caddr}, denial_key)
    l2_smt_root_empty = sl.smt_root({})
    l2_smt_proof_b = sl.smt_prove({}, denial_key)

    g2_op = {"txid": l1_tx2, "vout": 1}
    l2_id = sl.compute_log_id(
        NET, GEN, "release", "id/pub3ep", {"txid": reg_tx, "vout": 0}, g2_op,
        predecessor_log_id=l1_id, predecessor_terminal_denials_root=l1_smt_root,
    )

    # L0 seq=1 terminal handover at h=20 (< h_seg=30)
    cp_l0_p = {
        "batch_count": 1,
        "batch_root": _h("l0-b1"),
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": g0_op,
        "handover_next_policy": k_l1["pol"],
        "handover_next_vout": 1,
        "issuer": iss_pin_orig,
        "log_id": l0_id,
        "network": NET,
        "prev_log_outpoint": g0_op,
        "role": "release",
        "seq": 1,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l0 = sl.sign_envelope(cp_l0_p, [k_rel["sk"]])

    # L1 seq=1 (non-terminal, denials_root == SMT_EMPTY_ROOT) at h=35 (>= h_seg=30!)
    cp_l1_1_p = {
        "batch_count": 1,
        "batch_root": _h("l1-b1"),
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GEN,
        "genesis_seal_outpoint": g1_op,
        "issuer": iss_pin_post,
        "log_id": l1_id,
        "network": NET,
        "next_log_policy": k_l1["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l0_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "prev_log_outpoint": g1_op,
        "role": "release",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1_1 = sl.sign_envelope(cp_l1_1_p, [k_rel["sk"]])
    l1_1_sid = sl.checkpoint_state_id(cp_l1_1_p)

    # L1 seq=2 terminal handover at h=36 carrying rec_a in denials_root
    cp_l1_p = {
        "batch_count": 1,
        "batch_root": _h("l1-b2"),
        "checkpoints_root": sl.ckpt_leaf(1, l1_1_sid).hex(),
        "cumulative_entries_count": 2,
        "denials_root": l1_smt_root,
        "genesis": GEN,
        "genesis_seal_outpoint": g1_op,
        "handover_next_policy": k_l2["pol"],
        "handover_next_vout": 1,
        "issuer": iss_pin_post,
        "log_id": l1_id,
        "network": NET,
        "predecessor_log_id": l0_id,
        "prev_checkpoint_id": l1_1_sid,
        "prev_log_outpoint": {"txid": l1_tx1, "vout": 1},
        "role": "release",
        "seq": 2,
        "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l1 = sl.sign_envelope(cp_l1_p, [k_rel["sk"]])

    # L2 seq=1 at h=40 (honestly inherits denials_root == l1_smt_root)
    cp_l2_1_p = {
        "batch_count": 1,
        "batch_root": _h("l2-b1"),
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1,
        "denials_root": l1_smt_root,
        "genesis": GEN,
        "genesis_seal_outpoint": g2_op,
        "issuer": iss_pin_post,
        "log_id": l2_id,
        "network": NET,
        "next_log_policy": k_l2["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l1_id,
        "predecessor_terminal_denials_root": l1_smt_root,
        "prev_log_outpoint": g2_op,
        "role": "release",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l2_1 = sl.sign_envelope(cp_l2_1_p, [k_rel["sk"]])
    l2_1_sid = sl.checkpoint_state_id(cp_l2_1_p)

    # L2 seq=2 FRAUDULENT (illegally drops rec_a -> denials_root == SMT_EMPTY_ROOT!) at h=45
    cp_l2_2_fraud_p = {
        "batch_count": 1,
        "batch_root": _h("l2-b2"),
        "checkpoints_root": sl.ckpt_leaf(1, l2_1_sid).hex(),
        "cumulative_entries_count": 2,
        "denials_root": l2_smt_root_empty,
        "genesis": GEN,
        "genesis_seal_outpoint": g2_op,
        "issuer": iss_pin_post,
        "log_id": l2_id,
        "network": NET,
        "next_log_policy": k_l2["pol"],
        "next_log_vout": 1,
        "predecessor_log_id": l1_id,
        "prev_checkpoint_id": l2_1_sid,
        "prev_log_outpoint": {"txid": l2_tx1, "vout": 1},
        "role": "release",
        "seq": 2,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp_l2_2_fraud = sl.sign_envelope(cp_l2_2_fraud_p, [k_rel["sk"]])

    # L2 seq=2 HONEST (keeps l1_smt_root, for F-16A non-conviction fraud proof premature journal write)
    cp_l2_2_hon_p = {
        **cp_l2_2_fraud_p,
        "denials_root": l1_smt_root,
    }
    cp_l2_2_hon = sl.sign_envelope(cp_l2_2_hon_p, [k_rel["sk"]])

    # 0x0b(role="log_seal", h_c=35) targeting L1's log_id (valid post-break since h_c=35 >= h_seg=30!)
    brk_obj_l1 = {
        "genesis": GEN,
        "h_c": 35,
        "issuer": {"name": "id/pub3ep", "registration": {"txid": reg_tx, "vout": 0}},
        "log_id": l1_id,
        "name_input": {"txid": _h("c1-13-own2-auth-32"), "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    opret_0b_l1 = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj_l1).hex(), h_c=35).hex()

    def build_chain_f14(include_0b: bool, honest_cp2: bool = False) -> dict:
        tx2_id = l2_tx2_honest if honest_cp2 else l2_tx2_fraud
        cp2_env = cp_l2_2_hon if honest_cp2 else cp_l2_2_fraud
        upds = [
            {
                "block_hash": _h("blk-5"),
                "confirmed_height": 5,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": fu_spk,
                "owner_authored": True,
                "owner_policy": k_own1["pol"],
                "prev_owner_sighash_all": True,
                "txid": reg_tx,
                "value": nv_rel,
                "vout": 0,
            },
            # Custody break at h_seg=30 (non-SIGHASH_ALL transfer own1 -> own2)
            {
                "block_hash": _h("blk-30"),
                "confirmed_height": 30,
                "op": "NAME_UPDATE",
                "output_script_hex": brk_spk,
                "owner_authored": False,
                "owner_policy": k_own2["pol"],
                "prev_input": {"sighash_bytes": [0x81], "txid": reg_tx, "vout": 0, "witness_policy": k_own1["pol"]},
                "prev_owner_sighash_all": False,
                "txid": brk_tx,
                "value": nv_rel,
                "vout": 0,
            },
            # Post-break owner-authored update at h=32 establishing live link.release under own2
            {
                "block_hash": _h("blk-32"),
                "confirmed_height": 32,
                "op": "NAME_UPDATE",
                "output_script_hex": upd_0b_spk,
                "owner_authored": True,
                "owner_policy": k_own2["pol"],
                "prev_input": {"sighash_bytes": [0x01], "txid": brk_tx, "vout": 0, "witness_policy": k_own2["pol"]},
                "prev_owner_sighash_all": True,
                "txid": _h("c1-13-own2-auth-32"),
                "value": nv_rel,
                "vout": 0,
            },
        ]
        if include_0b:
            upds.append(
                {
                    "block_hash": _h("blk-50"),
                    "confirmed_height": 50,
                    "op": "NAME_UPDATE",
                    "opreturns": [{"script_pubkey_hex": opret_0b_l1, "value_sat": 0}],
                    "output_script_hex": upd_0b_spk,
                    "owner_authored": True,
                    "owner_policy": k_own2["pol"],
                    "prev_input": {"sighash_bytes": [0x01], "txid": _h("c1-13-own2-auth-32"), "vout": 0, "witness_policy": k_own2["pol"]},
                    "prev_owner_sighash_all": True,
                    "txid": tx_0b,
                    "value": nv_rel,
                    "vout": 0,
                }
            )
        return {
            "best_header_height": tip_h,
            "block_times": block_times,
            "blocks": blocks,
            "clock_watermark": tip_time,
            "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
            "genesis": GEN,
            "in_ibd": False,
            "names": {
                "id/pub3ep": {
                    "history_available": True,
                    "history_truncated": False,
                    "last_update_height": upds[-1]["confirmed_height"],
                    "owner_policy": k_own2["pol"],
                    "registration": {"txid": reg_tx, "vout": 0},
                    "updates": upds,
                    "value": nv_rel,
                }
            },
            "network": NET,
            "node_reachable": True,
            "now": tip_time,
            "observation_bracket": {
                "consistent": True,
                "end": {"hash": tip_hash, "height": tip_h},
                "start": {"hash": tip_hash, "height": tip_h},
            },
            "tip_first_sight": tip_time,
            "tip_hash": tip_hash,
            "tip_header_time": tip_time,
            "tip_height": tip_h,
            "txindex": True,
            "txs": {
                base_tx: {
                    "block_hash": _h("blk-1"),
                    "block_time": block_times["1"],
                    "confirmed_height": 1,
                    "inputs": [],
                    "outputs": {"0": {"script_pubkey_hex": k_own1["spk"], "value_sat": 100000}},
                },
                g0_tx: {
                    "block_hash": _h("blk-10"),
                    "block_time": block_times["10"],
                    "confirmed_height": 10,
                    "inputs": [{"prev_txid": base_tx, "prev_vout": 0, "witness": [_der_sig(), k_own1["cpk"]]}],
                    "outputs": {"0": {"script_pubkey_hex": k_l0["spk"], "spent_by_txid": l0_tx1, "value_sat": 5000}},
                },
                l0_tx1: {
                    "block_hash": _h("blk-20"),
                    "block_time": block_times["20"],
                    "confirmed_height": 20,
                    "inputs": [{"prev_txid": g0_tx, "prev_vout": 0, "witness": [_der_sig(), k_l0["cpk"]]}],
                    "outputs": {
                        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l0)).hex(), "value_sat": 0},
                        "1": {"script_pubkey_hex": k_l1["spk"], "spent_by_txid": l1_tx1, "value_sat": 5000},
                    },
                },
                l1_tx1: {
                    "block_hash": _h("blk-35"),
                    "block_time": block_times["35"],
                    "confirmed_height": 35,
                    "inputs": [{"prev_txid": l0_tx1, "prev_vout": 1, "witness": [_der_sig(), k_l1["cpk"]]}],
                    "outputs": {
                        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l1_1)).hex(), "value_sat": 0},
                        "1": {"script_pubkey_hex": k_l1["spk"], "spent_by_txid": l1_tx2, "value_sat": 5000},
                    },
                },
                l1_tx2: {
                    "block_hash": _h("blk-36"),
                    "block_time": block_times["36"],
                    "confirmed_height": 36,
                    "inputs": [{"prev_txid": l1_tx1, "prev_vout": 1, "witness": [_der_sig(), k_l1["cpk"]]}],
                    "outputs": {
                        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l1)).hex(), "value_sat": 0},
                        "1": {"script_pubkey_hex": k_l2["spk"], "spent_by_txid": l2_tx1, "value_sat": 5000},
                    },
                },
                l2_tx1: {
                    "block_hash": _h("blk-40"),
                    "block_time": block_times["40"],
                    "confirmed_height": 40,
                    "inputs": [{"prev_txid": l1_tx2, "prev_vout": 1, "witness": [_der_sig(), k_l2["cpk"]]}],
                    "outputs": {
                        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_l2_1)).hex(), "value_sat": 0},
                        "1": {"script_pubkey_hex": k_l2["spk"], "spent_by_txid": tx2_id, "value_sat": 5000},
                    },
                },
                tx2_id: {
                    "block_hash": _h("blk-45"),
                    "block_time": block_times["45"],
                    "confirmed_height": 45,
                    "inputs": [{"prev_txid": l2_tx1, "prev_vout": 1, "witness": [_der_sig(), k_l2["cpk"]]}],
                    "outputs": {
                        "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(), "value_sat": 0},
                        "1": {"script_pubkey_hex": k_l2["spk"], "value_sat": 5000},
                    },
                },
            },
        }

    fraud_l2 = {
        "cp_a": cp_l1,
        "cp_a_txid": l1_tx2,
        "cp_b": cp_l2_2_fraud,
        "cp_b_txid": l2_tx2_fraud,
        "fraud_mode": "illegal_reversion",
        "genesis": GEN,
        "genesis_seal_outpoint": g2_op,
        "log_id": l2_id,
        "network": NET,
        "predecessor_chain": [
            {"checkpoint": cp_l1, "checkpoint_txid": l1_tx2},
            {"checkpoint": cp_l0, "checkpoint_txid": l0_tx1},
        ],
        "predecessor_log_id": l1_id,
        "rec_a": rec_a,
        "role": "release",
        "smt_proof_a": l1_smt_proof_a,
        "smt_proof_b": l2_smt_proof_b,
        "type": "seallink-log-fraud/1",
    }

    # F-14 EXPLOIT: Post-break 0x0b(log_seal, h_c=35) FALSELY kills valid cross-handover Mode-4 fraud proof!
    j_14 = sv.FencedJournal(_h("c1-13-j14"), write_token=1, chain_scope=(NET, GEN))
    res_f14 = v.verify_log_fraud(fraud_l2, sv.ChainView(build_chain_f14(include_0b=True)), journal=j_14)
    assert res_f14.verdict == "REFUSE" and res_f14.refusal_code == "CRED_ISSUER_CLOSED", f"F-14 got {res_f14}"
    assert j_14.lookup_closure({"log_id": l2_id, "role": "release", "subject_kind": "log"}) is None

    # F-14 NEGATIVE CONTROL: Without post-break 0x0b(log_seal), exact same fraud proof convicts LOG_COMPROMISED!
    j_14_nc = sv.FencedJournal(_h("c1-13-j14-nc"), write_token=1, chain_scope=(NET, GEN))
    res_f14_nc = v.verify_log_fraud(fraud_l2, sv.ChainView(build_chain_f14(include_0b=False)), journal=j_14_nc)
    assert res_f14_nc.verdict == "ADMIT", f"F-14 NC expected ADMIT (conviction), got {res_f14_nc}"
    assert j_14_nc.lookup_closure({"log_id": l2_id, "role": "release", "subject_kind": "log"}) is not None

    # =========================================================================
    # PART 2: F-16A — verify_log_fraud premature journal write on NON-CONVICTION!
    # =========================================================================
    # Clean 1-epoch unbroken log L_clean with 0x0b(log_seal, h_c=80) at h=85; submit INVALID Mode-4 fraud (honest seq=2 -> CHAIN_FRAME_INVALID!)
    cd_16a = build_chain_f14(include_0b=False, honest_cp2=True)
    # Remove custody break on id/pub3ep so 0x0b(log_seal, h_c=80) applies to L0 -> L1 -> L2
    brk_obj_l2_late = {
        "genesis": GEN,
        "h_c": 80,
        "issuer": {"name": "id/pub3ep", "registration": {"txid": reg_tx, "vout": 0}},
        "log_id": l2_id,
        "name_input": {"txid": _h("c1-13-own2-auth-32"), "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    opret_0b_late = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj_l2_late).hex(), h_c=80).hex()
    # Make h=30 transfer a lawful SIGHASH_ALL cold rotation (no custody break!)
    cd_16a["names"]["id/pub3ep"]["updates"][1]["prev_input"]["sighash_bytes"] = [0x01]
    cd_16a["names"]["id/pub3ep"]["updates"][1]["prev_owner_sighash_all"] = True
    cd_16a["names"]["id/pub3ep"]["updates"].append(
        {
            "block_hash": _h("blk-85"),
            "confirmed_height": 85,
            "op": "NAME_UPDATE",
            "opreturns": [{"script_pubkey_hex": opret_0b_late, "value_sat": 0}],
            "output_script_hex": upd_0b_spk,
            "owner_authored": True,
            "owner_policy": k_own2["pol"],
            "prev_input": {"sighash_bytes": [0x01], "txid": _h("c1-13-own2-auth-32"), "vout": 0, "witness_policy": k_own2["pol"]},
            "prev_owner_sighash_all": True,
            "txid": _h("c1-13-0x0b-late"),
            "value": nv_rel,
            "vout": 0,
        }
    )
    bogus_fraud = {
        "cp_next": cp_l2_2_hon,
        "cp_next_txid": l2_tx2_honest,
        "cp_prev": cp_l2_1,
        "cp_prev_txid": l2_tx1,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": g2_op,
        "log_id": l2_id,
        "network": NET,
        "predecessor_chain": [
            {"checkpoint": cp_l1, "checkpoint_txid": l1_tx2},
            {"checkpoint": cp_l0, "checkpoint_txid": l0_tx1},
        ],
        "predecessor_log_id": l1_id,
        "role": "release",
        "type": "seallink-log-fraud/1",
    }
    j_16a = sv.FencedJournal(_h("c1-13-j16a"), write_token=1, chain_scope=(NET, GEN))
    res_16a = v.verify_log_fraud(bogus_fraud, sv.ChainView(cd_16a), journal=j_16a)
    assert res_16a.verdict == "REFUSE" and res_16a.refusal_code == "CHAIN_FRAME_INVALID", f"F-16A got {res_16a}"
    assert j_16a.pos >= 1, f"F-16A expected premature journal write on invalid fraud proof, got pos={j_16a.pos}"

    # =========================================================================
    # PART 3: F-16B — verify_member_entry_proof:15396 premature SEAL_SPENT write
    # BEFORE checking _name_pin_equal(e_res, member_pin) at line 15414!
    # =========================================================================
    k_op_own = _mk_key("c1-13-op-own")
    k_mem_own = _mk_key("c1-13-mem-own")
    k_mem_seal = _mk_key("c1-13-mem-seal")
    k_other_mem = _mk_key("c1-13-other-mem")

    mem_seal_tx = _h("c1-13-mem-seal-tx")
    mem_spend_tx = _h("c1-13-mem-spend-tx")
    op_reg_tx = _h("c1-13-op-reg")

    # Build a legitimate public MemberEntry for id/real-member whose seal was spent
    mem_entry = {
        "name": "id/real-member",
        "network": NET,
        "owner": "id/op-org",
        "owner_policy": k_mem_own["pol"],
        "registration": {"txid": _h("reg-real-member"), "vout": 0},
        "salt": _h("mem-salt"),
        "seal": {"script_policy": k_mem_seal["pol"], "txid": mem_seal_tx, "vout": 0},
        "type": "seallink-member-entry/1",
    }
    m_root, m_proofs = sl.build_salted_set_merkle([mem_entry], depth=34, mask_seed=b"\x77" * 32)
    m_head = {
        "merkle_root": m_root,
        "network": NET,
        "owner": "id/op-org",
        "seq": 1,
        "set_kind": "members",
        "type": "seallink-set-head/1",
    }
    mem_proof = {
        "entry": mem_entry,
        "head": m_head,
        "proof": m_proofs[sl.signing_digest(mem_entry).hex()],
    }
    op_man = {
        "network": NET,
        "owner": "id/op-org",
        "seq": 1,
        "sets": {"members": {"seq": 1, "sha256": sl.content_addr(m_head)}},
        "type": "seallink-manifest/1",
    }
    op_nv = sl.jcs_encode({"m": {"h": sl.content_addr(op_man), "s": 1}}).decode()
    op_fu_spk = _fu_script("id/op-org", op_nv, k_op_own["pol"])
    cd_16b = build_chain_f14(include_0b=False)
    cd_16b["txs"][mem_seal_tx] = {
        "block_hash": _h("blk-15"),
        "block_time": block_times["15"],
        "confirmed_height": 15,
        "inputs": [{"prev_txid": base_tx, "prev_vout": 0, "witness": [_der_sig(), k_own1["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": k_mem_seal["spk"], "spent_by_txid": mem_spend_tx, "value_sat": 5000}},
    }
    cd_16b["txs"][mem_spend_tx] = {
        "block_hash": _h("blk-25"),
        "block_time": block_times["25"],
        "confirmed_height": 25,
        "inputs": [{"prev_txid": mem_seal_tx, "prev_vout": 0, "witness": [_der_sig(), k_mem_seal["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": k_mem_seal["spk"], "value_sat": 4000}},
    }
    cd_16b["names"]["id/op-org"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 10,
        "owner_policy": k_op_own["pol"],
        "registration": {"txid": op_reg_tx, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-10"),
                "confirmed_height": 10,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": op_fu_spk,
                "owner_authored": True,
                "owner_policy": k_op_own["pol"],
                "prev_owner_sighash_all": True,
                "txid": op_reg_tx,
                "value": op_nv,
                "vout": 0,
            }
        ],
        "value": op_nv,
    }
    # Caller asks about a completely UNRELATED member_pin ("id/unrelated-member" != "id/real-member")!
    unrelated_pin = {
        "name": "id/unrelated-member",
        "owner_policy": k_other_mem["pol"],
        "registration": {"txid": _h("reg-unrelated"), "vout": 0},
    }
    j_16b = sv.FencedJournal(_h("c1-13-j16b"), write_token=1, chain_scope=(NET, GEN))
    res_16b = v.verify_member_entry_proof(
        mem_proof,
        unrelated_pin,
        "id/op-org",
        op_man,
        sv.ChainView(cd_16b),
        journal=j_16b,
    )
    assert res_16b.verdict == "REFUSE" and res_16b.refusal_code == "SEAL_SPENT", f"F-16B got {res_16b}"
    assert j_16b.pos == 1 and j_16b.lookup_closure({"outpoint": {"txid": mem_seal_tx, "vout": 0}, "subject_kind": "seal"}) is not None

    # =========================================================================
    # PART 4: F-16C — verify_artifact_ticket:13648 gossip loop swallows JOURNAL_FENCED -> ADMIT!
    # =========================================================================
    # Build minimal valid ArtifactTicket with 1 trusted notary act on id/notary1
    k_not_own = _mk_key("c1-13-not-own")
    k_not_role = _mk_key("c1-13-not-role")
    k_not_seal = _mk_key("c1-13-not-seal")
    not_reg_tx = _h("c1-13-not-reg")
    not_seal_tx = _h("c1-13-not-seal-tx")
    not_act_tx = _h("c1-13-not-act-tx")
    not_nv = sl.jcs_encode({"link": {"notary": k_not_role["xpk"]}}).decode()
    not_fu_spk = _fu_script("id/notary1", not_nv, k_not_own["pol"])

    # Also register a SECOND trusted notary id/notary-comp that has a confirmed 0x0b(role="notary") break!
    k_nc_own = _mk_key("c1-13-nc-own")
    k_nc_role = _mk_key("c1-13-nc-role")
    nc_reg_tx = _h("c1-13-nc-reg")
    nc_0b_tx = _h("c1-13-nc-0b")
    nc_nv = sl.jcs_encode({"link": {"notary": k_nc_role["xpk"]}}).decode()
    nc_fu_spk = _fu_script("id/notary-comp", nc_nv, k_nc_own["pol"])
    nc_upd_spk = _upd_script("id/notary-comp", nc_nv, k_nc_own["pol"])
    nc_brk_obj = {
        "compromised_policy": {"m": 1, "pks": [k_nc_role["xpk"]]},
        "genesis": GEN,
        "h_c": 10,
        "issuer": {"name": "id/notary-comp", "registration": {"txid": nc_reg_tx, "vout": 0}},
        "name_input": {"txid": nc_reg_tx, "vout": 0},
        "role": "notary",
        "type": "seallink-credential-break/1",
    }
    nc_0b_opret = sl.encode_opreturn(0x0B, sl.signing_digest(nc_brk_obj).hex(), h_c=10).hex()

    not_pin = {"name": "id/notary1", "owner_policy": k_not_own["pol"], "registration": {"txid": not_reg_tx, "vout": 0}}
    not_role_pin = {**not_pin, "role_policy": {"m": 1, "pks": [k_not_role["xpk"]]}}
    not_reg_pin = {"name": "id/notary1", "registration": {"txid": not_reg_tx, "vout": 0}}
    nc_pin = {"name": "id/notary-comp", "owner_policy": k_nc_own["pol"], "registration": {"txid": nc_reg_tx, "vout": 0}}
    nc_role_pin = {**nc_pin, "role_policy": {"m": 1, "pks": [k_nc_role["xpk"]]}}
    nc_reg_pin = {"name": "id/notary-comp", "registration": {"txid": nc_reg_tx, "vout": 0}}

    art_ident = {"digest": _h("artifact-bytes"), "scheme": "sha256"}
    target_id = sl.artifact_target_id(art_ident)
    act_p = {
        "act_kind": "artifact-notarization",
        "attested_at": block_times["20"],
        "details": {
            "artifact_identity": art_ident,
            "claims": [{"claim_id": "seallink/build-attestation", "verdict": "pass"}],
            "kind": "artifact-notarization",
        },
        "genesis": GEN,
        "lifecycle": "eternal",
        "network": NET,
        "notary": not_role_pin,
        "target_sha256": target_id,
        "tip_hash": _h("blk-19"),
        "tip_height": 19,
        "type": "seallink-notary/1",
    }
    act_env = sl.sign_envelope(act_p, [k_not_role["sk"]])
    # Provisional gossip revocation signed by compromised id/notary-comp matching target:{target_id}|*
    gossip_rev = sl.sign_envelope(
        {
            "denial_key": f"target:{target_id}|*",
            "genesis": GEN,
            "issued_at": tip_time - 30,
            "issuer": nc_role_pin,
            "log_id": _h("nc-log-id"),
            "network": NET,
            "reason_code": "gossip-veto",
            "role": "notary",
            "state_seq": 1,
            "type": "seallink-log-revocation/1",
        },
        [k_nc_role["sk"]],
    )

    cd_16c = build_chain_f14(include_0b=False)
    cd_16c["txs"][not_act_tx] = {
        "block_hash": _h("blk-20"),
        "block_time": block_times["20"],
        "confirmed_height": 20,
        "inputs": [{"prev_txid": base_tx, "prev_vout": 0, "witness": [_der_sig(), k_own1["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x04, sl.content_addr(act_env)).hex(), "value_sat": 0}},
    }
    cd_16c["names"]["id/notary1"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 10,
        "owner_policy": k_not_own["pol"],
        "registration": {"txid": not_reg_tx, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-10"),
                "confirmed_height": 10,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": not_fu_spk,
                "owner_authored": True,
                "owner_policy": k_not_own["pol"],
                "prev_owner_sighash_all": True,
                "txid": not_reg_tx,
                "value": not_nv,
                "vout": 0,
            }
        ],
        "value": not_nv,
    }
    cd_16c["names"]["id/notary-comp"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 25,
        "owner_policy": k_nc_own["pol"],
        "registration": {"txid": nc_reg_tx, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-10"),
                "confirmed_height": 10,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": nc_fu_spk,
                "owner_authored": True,
                "owner_policy": k_nc_own["pol"],
                "prev_owner_sighash_all": True,
                "txid": nc_reg_tx,
                "value": nc_nv,
                "vout": 0,
            },
            {
                "block_hash": _h("blk-25"),
                "confirmed_height": 25,
                "op": "NAME_UPDATE",
                "opreturns": [{"script_pubkey_hex": nc_0b_opret, "value_sat": 0}],
                "output_script_hex": nc_upd_spk,
                "owner_authored": True,
                "owner_policy": k_nc_own["pol"],
                "prev_input": {"sighash_bytes": [0x01], "txid": nc_reg_tx, "vout": 0, "witness_policy": k_nc_own["pol"]},
                "prev_owner_sighash_all": True,
                "txid": nc_0b_tx,
                "value": nc_nv,
                "vout": 0,
            },
        ],
        "value": nc_nv,
    }

    # Build an untrusted notary act so ticket_untrusted passes schema, runs gossip loop L13648, and skips verify_notary_act!
    untrusted_act = sl.sign_envelope(
        {
            **act_p,
            "notary": {
                "name": "id/untrusted-notary",
                "owner_policy": k_own1["pol"],
                "registration": {"txid": _h("reg-untrusted"), "vout": 0},
                "role_policy": {"m": 1, "pks": [k_not_role["xpk"]]},
            },
        },
        [k_not_role["sk"]],
    )
    ticket_empty = {
        "artifact_identity": art_ident,
        "genesis": GEN,
        "network": NET,
        "notarizations": [{"anchor_txid": not_act_tx, "notary_act": untrusted_act}],
        "target_sha256": target_id,
        "type": "seallink-ticket/1",
    }
    tkt_policy = {
        "allow_reinstatement": False,
        "mode": "standard",
        "quorum_m": 1,
        "required_claims": ["seallink/build-attestation"],
        "trusted_notaries": [{"notary_pin": not_reg_pin}, {"notary_pin": nc_reg_pin}],
    }
    # F-16C(1): Untrusted ticket (refused ARTIFACT_QUORUM_UNMET/POLICY_DENIED) STILL mutates journal via gossip loop!
    j_16c_mut = sv.FencedJournal(_h("c1-13-j16c-mut"), write_token=1, chain_scope=(NET, GEN))
    res_16c_mut = v.verify_artifact_ticket(
        ticket_empty, tkt_policy, sv.ChainView(cd_16c), journal=j_16c_mut, provisional_revocations=[gossip_rev]
    )
    assert res_16c_mut.verdict == "REFUSE" and res_16c_mut.refusal_code != "WIRE_MEMBER", f"F-16C(1) got {res_16c_mut}"
    assert j_16c_mut.pos == 1, f"F-16C(1) expected premature gossip journal write pos=1, got {j_16c_mut.pos}"

    # F-16C(2): When external CAS witness fences right before gossip loop line 13648,
    # line 13653 swallows JOURNAL_FENCED via `continue` and returns ARTIFACT_* instead of JOURNAL_FENCED!
    jid_16c = _h("c1-13-j16c")
    class FencingWitness(dict):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.checks = 0
        def get(self, key, default=None):
            if key == "active_write_token":
                self.checks += 1
                return 1 if self.checks <= 1 else 2
            return super().get(key, default)

    ew_16c = FencingWitness(
        active_write_token=1,
        commitment=sl.journal_commit_init(jid_16c, NET, GEN),
        genesis=GEN,
        journal_id=jid_16c,
        network=NET,
        pos=0,
    )
    j_16c = sv.FencedJournal(jid_16c, external_witness=ew_16c, write_token=1, chain_scope=(NET, GEN))
    res_16c = v.verify_artifact_ticket(
        ticket_empty, tkt_policy, sv.ChainView(cd_16c), journal=j_16c, provisional_revocations=[gossip_rev]
    )
    assert res_16c.verdict == "REFUSE" and res_16c.refusal_code == res_16c_mut.refusal_code, f"F-16C(2) got {res_16c}"
    assert j_16c.check_continuity() == "JOURNAL_FENCED"

    print("[PASS] poc_c1_13_fraud_log_root_height_and_journal:")
    print(f"  F-14  (verify_log_fraud drops L_0 log_root_height on L_1):  {res_f14.verdict} {res_f14.refusal_code} (NC no 0x0b: {res_f14_nc.verdict} + conviction)")
    print(f"  F-16A (verify_log_fraud premature journal write on refuse): {res_16a.refusal_code}, journal.pos={j_16a.pos}")
    print(f"  F-16B (verify_member_entry_proof pre-match SEAL_SPENT):     {res_16b.refusal_code}, journal.pos={j_16b.pos}")
    print(f"  F-16C (verify_artifact_ticket gossip pre-auth & swallow):   mut pos={j_16c_mut.pos}, fenced returned {res_16c.refusal_code} (continuity={j_16c.check_continuity()})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

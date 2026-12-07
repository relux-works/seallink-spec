#!/usr/bin/env python3
"""PoC C1-06 (F-06, HIGH, Class I): Non-Terminal TrustedEpochAnchor Reorg Deadlock,
Reorg-Equivocation LOG_COMPROMISED Evasion, & Policy-TEA-Upgrade Permanent Brick.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  Vector A (Honest Reorg Deadlock under Non-Terminal TEA):
    With non-terminal TEA pinned at seq=2 and persisted journal head ex_head at
    seq=4 whose block was later orphaned, advancing to honest cp5 (seq=5) with
    valid reorg_prev_checkpoint=cp4_remined (same state_id), inclusion proof,
    and RFC 9162 consistency proof FAILS with CHAIN_FRAME_INVALID because
    line 11772 recursively invokes verify_log_checkpoint(cp4_remined, ...,
    journal=None, trusted_epoch_anchor=tea) WITHOUT head_inclusion_proof,
    tripping line 11865 (4 >= 2 + 2).
  Vector B (Dishonest Reorg-Equivocation LOG_COMPROMISED Evasion):
    When cp4_evil on the re-mined fork EQUIVOCATES (rp_sid != ex_state_id), the
    same recursive CHAIN_FRAME_INVALID at line 11796 aborts BEFORE line 11812
    (if rp_sid != ex_state_id:), returning CHAIN_FRAME_INVALID with ZERO
    LOG_COMPROMISED closure recorded in the journal!
    Negative Control B: Exact same equivocation with trusted_epoch_anchor=None
    reaches line 11812, records durable LOG_COMPROMISED closure, and refuses
    LOG_COMPROMISED.
  Vector C (Policy TEA Upgrade Permanent Brick):
    With non-orphaned persisted head ex_head at seq=2 and policy TEA upgraded
    to non-terminal seq=3, advancing to cp5 (seq=5) triggers BOTH line 11741
    (requiring head_inclusion_proof.leaf_index == 1) AND line 11866 (requiring
    head_inclusion_proof.leaf_index == 2) on the SAME head_inclusion_proof
    argument, while the fallback reorg_prev_checkpoint path at seq=2 is refused
    at line 11488 (seq < TEA.seq). Both leaf_index=1 and leaf_index=2 AND the
    fallback path return CHAIN_FRAME_INVALID -> mathematically impossible to
    advance!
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


def _firstupdate_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True)

    tip_h = 200
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash = _h(f"blk-{tip_h}")
    tip_time = block_times[str(tip_h)]

    k_own = _mk_key("c1-06-own")
    k_rel = _mk_key("c1-06-rel")
    k_log = _mk_key("c1-06-log-seal")

    base_tx = _h("base-coinbase")
    reg_tx = _h("reg-id/logop")
    gen_tx = _h("gen-seal-tx")

    nv_str = sl.jcs_encode({"link": {"release": k_rel["xpk"]}}).decode()
    fu_spk = _firstupdate_script("id/logop", nv_str, k_own["pol"])

    iss_pin = {
        "name": "id/logop",
        "owner_policy": k_own["pol"],
        "registration": {"txid": reg_tx, "vout": 0},
        "role_policy": {"m": 1, "pks": [k_rel["xpk"]]},
    }
    gen_op = {"txid": gen_tx, "vout": 0}
    log_id = sl.compute_log_id(NET, GEN, "release", iss_pin["name"], iss_pin["registration"], gen_op)

    # Build a 5-checkpoint honest log chain: seq 1..5
    # Track RFC 9162 leaves = [ckpt_leaf(1, sid1), ckpt_leaf(2, sid2), ...]
    def build_chain_seq(
        variant_tag: str,
        evil_seq4: bool = False,
        orphan_seq4_block: bool = False,
    ) -> tuple[dict, list[dict], list[str], list[bytes]]:
        txs = {
            base_tx: {
                "block_hash": _h("blk-1"),
                "block_time": block_times["1"],
                "confirmed_height": 1,
                "inputs": [],
                "outputs": {"0": {"script_pubkey_hex": k_own["spk"], "value_sat": 100000}},
            },
            reg_tx: {
                "block_hash": _h("blk-5"),
                "block_time": block_times["5"],
                "confirmed_height": 5,
                "inputs": [{"prev_txid": base_tx, "prev_vout": 0, "witness": [_der_sig(), k_own["cpk"]]}],
                "outputs": {"0": {"script_pubkey_hex": fu_spk, "value_sat": 10000}},
            },
        }
        cp_envs: list[dict] = []
        cp_txids: list[str] = []
        leaves: list[bytes] = []
        prev_op = gen_op
        prev_cid: str | None = None

        # Genesis seal tx created at h=10
        tx1_id = _h("shared-cp-1")
        txs[gen_tx] = {
            "block_hash": _h("blk-10"),
            "block_time": block_times["10"],
            "confirmed_height": 10,
            "inputs": [{"prev_txid": base_tx, "prev_vout": 0, "witness": [_der_sig(), k_own["cpk"]]}],
            "outputs": {"0": {"script_pubkey_hex": k_log["spk"], "spent_by_txid": tx1_id, "value_sat": 5000}},
        }

        for seq in range(1, 7):
            tag_s = f"{variant_tag}-cp-{seq}" if seq >= 4 else f"shared-cp-{seq}"
            txid = tx1_id if seq == 1 else _h(tag_s)
            nxt_tag = f"{variant_tag}-cp-{seq + 1}" if (seq + 1) >= 4 else f"shared-cp-{seq + 1}"
            nxt_txid = _h(nxt_tag) if seq < 6 else None
            # For seq 1..3 keep identical batch_roots across all chains; for seq 4 evil_seq4 alters batch_root!
            b_salt = f"evil-batch-4" if (seq == 4 and evil_seq4) else f"honest-batch-{seq}"
            b_root = _h(b_salt)
            cp_root = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
            p = {
                "batch_count": 1,
                "batch_root": b_root,
                "checkpoints_root": cp_root,
                "cumulative_entries_count": seq,
                "denials_root": sl.SMT_EMPTY_ROOT,
                "genesis": GEN,
                "genesis_seal_outpoint": gen_op,
                "issuer": iss_pin,
                "log_id": log_id,
                "network": NET,
                "next_log_policy": k_log["pol"],
                "next_log_vout": 1,
                "prev_log_outpoint": prev_op,
                "role": "release",
                "seq": seq,
                "terminal": False,
                "type": "seallink-log-checkpoint/1",
            }
            if seq >= 2:
                assert prev_cid is not None
                p["prev_checkpoint_id"] = prev_cid
            env = sl.sign_envelope(p, [k_rel["sk"]])
            sid = sl.checkpoint_state_id(p)
            cid = sl.object_id(p)
            h_s = 20 + seq * 10
            bhash = _h(f"orphan-blk-{h_s}") if (seq == 4 and orphan_seq4_block) else _h(f"blk-{h_s}")
            out1: dict = {"script_pubkey_hex": k_log["spk"], "value_sat": 5000}
            if nxt_txid is not None:
                out1["spent_by_txid"] = nxt_txid
            txs[txid] = {
                "block_hash": bhash,
                "block_time": block_times[str(h_s)],
                "confirmed_height": h_s,
                "inputs": [{"prev_txid": prev_op["txid"], "prev_vout": prev_op["vout"], "witness": [_der_sig(), k_log["cpk"]]}],
                "outputs": {
                    "0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
                    "1": out1,
                },
            }
            cp_envs.append(env)
            cp_txids.append(txid)
            leaves.append(sl.ckpt_leaf(seq, sid))
            prev_op = {"txid": txid, "vout": 1}
            prev_cid = sid

        # Patch gen_tx spent_by_txid to actual cp_txids[0]
        txs[gen_tx]["outputs"]["0"]["spent_by_txid"] = cp_txids[0]
        # Patch seq 3 -> seq 4 spent_by_txid
        txs[cp_txids[2]]["outputs"]["1"]["spent_by_txid"] = cp_txids[3]

        cd = {
            "best_header_height": tip_h,
            "block_times": block_times,
            "blocks": dict(blocks),
            "clock_watermark": tip_time,
            "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
            "genesis": GEN,
            "in_ibd": False,
            "names": {
                "id/logop": {
                    "history_available": True,
                    "history_truncated": False,
                    "last_update_height": 5,
                    "owner_policy": k_own["pol"],
                    "registration": {"txid": reg_tx, "vout": 0},
                    "updates": [
                        {
                            "block_hash": _h("blk-5"),
                            "confirmed_height": 5,
                            "firstupdate_self_funded": True,
                            "op": "NAME_FIRSTUPDATE",
                            "output_script_hex": fu_spk,
                            "owner_authored": True,
                            "owner_policy": k_own["pol"],
                            "prev_owner_sighash_all": True,
                            "txid": reg_tx,
                            "value": nv_str,
                            "vout": 0,
                        }
                    ],
                    "value": nv_str,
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
            "txs": txs,
        }
        return cd, cp_envs, cp_txids, leaves

    # Build initial fork (where cp4_old is confirmed in blk-60) & reorged fork (honest re-mined cp4 + cp5)
    cd_old, cps_old, txs_old, leaves_old = build_chain_seq("old-fork", evil_seq4=False)
    cd_honest, cps_hon, txs_hon, leaves_hon = build_chain_seq("remined-honest", evil_seq4=False)
    cd_evil, cps_evil, txs_evil, leaves_evil = build_chain_seq("remined-evil", evil_seq4=True)

    # Note: on cd_honest and cd_evil, blk-60 IS in blocks, while old-fork's cp4 had a different block_hash that gets orphaned!
    # So simulate a reorg by recording ex_head with block_hash = _h("orphaned-blk-60") (NOT in cd_honest["blocks"])!
    cd_old["blocks"][_h("orphaned-blk-60")] = 60
    cd_old["txs"][txs_old[3]]["block_hash"] = _h("orphaned-blk-60")

    def make_tea(cp_env: dict, cp_txid: str) -> dict:
        p = cp_env["payload"]
        return {
            "checkpoint_state_id": sl.checkpoint_state_id(p),
            "checkpoint_txid": cp_txid,
            "checkpoints_root": p["checkpoints_root"],
            "denials_root": p["denials_root"],
            "genesis_seal_outpoint": gen_op,
            "issuer_name": iss_pin["name"],
            "issuer_registration": iss_pin["registration"],
            "log_id": log_id,
            "log_root_height": 30,
            "next_log_policy": k_log["pol"],
            "next_log_vout": 1,
            "root_log_id": log_id,
            "seq": p["seq"],
            "terminal": False,
        }

    tea_seq2 = make_tea(cps_hon[1], txs_hon[1])
    tea_seq3 = make_tea(cps_hon[2], txs_hon[2])

    def _snap_head(cd_src: dict, tx_list: list[str], idx_head: int) -> sv.ChainView:
        snap = copy.deepcopy(cd_src)
        snap["txs"][tx_list[idx_head]]["outputs"]["1"].pop("spent_by_txid", None)
        for later_tx in tx_list[idx_head + 1 :]:
            snap["txs"].pop(later_tx, None)
        return sv.ChainView(snap)

    # Helper: seed a journal at cp4_old (with orphaned block_hash)
    def seed_journal_at_orphaned_cp4(label: str) -> sv.FencedJournal:
        j = sv.FencedJournal(_h(label), write_token=1, chain_scope=(NET, GEN))
        for idx_s in range(4):
            r_s = v.verify_log_checkpoint(cps_old[idx_s], txs_old[idx_s], _snap_head(cd_old, txs_old, idx_s), journal=j)
            assert r_s.verdict == "ADMIT", (idx_s, r_s)
        return j

    # --- VECTOR A: Honest reorg deadlock under non-terminal TEA(seq=2) (advancing to seq=5) ---
    j_a = seed_journal_at_orphaned_cp4("c1-06-ja")
    cd_hon_at5 = copy.deepcopy(cd_honest)
    cd_hon_at5["txs"][txs_hon[4]]["outputs"]["1"].pop("spent_by_txid", None)
    cd_hon_at5["txs"].pop(txs_hon[5], None)
    rp_incl_hon = sl.rfc9162_inclusion_proof(leaves_hon[:4], 3)
    rp_cons_hon = sl.rfc9162_consistency_proof(leaves_hon[:4], 3, 4)
    tea_incl_5 = sl.rfc9162_inclusion_proof(leaves_hon[:4], 1)
    tea_cons_5 = sl.rfc9162_consistency_proof(leaves_hon[:4], 1, 4)
    res_a = v.verify_log_checkpoint(
        cps_hon[4],
        txs_hon[4],
        sv.ChainView(cd_hon_at5),
        journal=j_a,
        trusted_epoch_anchor=tea_seq2,
        head_inclusion_proof=tea_incl_5,
        head_consistency_proof=tea_cons_5,
        reorg_prev_checkpoint=cps_hon[3],
        reorg_prev_checkpoint_txid=txs_hon[3],
        reorg_prev_checkpoints_proof=rp_incl_hon,
        reorg_prev_consistency_proof=rp_cons_hon,
    )
    assert res_a.verdict == "REFUSE" and res_a.refusal_code == "CHAIN_FRAME_INVALID", f"Vector A got {res_a}"
    # Verify exact same honest reorg SUCCEEDS without TEA (proving proof objects are 100% valid!)
    j_a_nc = seed_journal_at_orphaned_cp4("c1-06-ja-nc")
    res_a_nc = v.verify_log_checkpoint(
        cps_hon[4],
        txs_hon[4],
        sv.ChainView(cd_hon_at5),
        journal=j_a_nc,
        trusted_epoch_anchor=None,
        reorg_prev_checkpoint=cps_hon[3],
        reorg_prev_checkpoint_txid=txs_hon[3],
        reorg_prev_checkpoints_proof=rp_incl_hon,
        reorg_prev_consistency_proof=rp_cons_hon,
    )
    assert res_a_nc.verdict == "ADMIT", f"Vector A NC (no TEA) failed: {res_a_nc}"

    # --- VECTOR B: Reorg-equivocation LOG_COMPROMISED evasion on multi-step advance (seq 4 -> 6) under non-terminal TEA(seq=2) ---
    j_b = seed_journal_at_orphaned_cp4("c1-06-jb")
    rp_incl_evil = sl.rfc9162_inclusion_proof(leaves_evil[:5], 3)
    rp_cons_evil = sl.rfc9162_consistency_proof(leaves_evil[:5], 3, 5)
    res_b = v.verify_log_checkpoint(
        cps_evil[5],
        txs_evil[5],
        sv.ChainView(cd_evil),
        journal=j_b,
        trusted_epoch_anchor=tea_seq2,
        reorg_prev_checkpoint=cps_evil[3],
        reorg_prev_checkpoint_txid=txs_evil[3],
        reorg_prev_checkpoints_proof=rp_incl_evil,
        reorg_prev_consistency_proof=rp_cons_evil,
    )
    assert res_b.verdict == "REFUSE" and res_b.refusal_code == "CHAIN_FRAME_INVALID", f"Vector B got {res_b}"
    assert j_b.lookup_closure({"log_id": log_id, "role": "release", "subject_kind": "log"}) is None

    # Negative Control B: Exact same equivocation (seq 4 -> 6) with trusted_epoch_anchor=None convicts LOG_COMPROMISED!
    j_b_nc = seed_journal_at_orphaned_cp4("c1-06-jb-nc")
    res_b_nc = v.verify_log_checkpoint(
        cps_evil[5],
        txs_evil[5],
        sv.ChainView(cd_evil),
        journal=j_b_nc,
        trusted_epoch_anchor=None,
        reorg_prev_checkpoint=cps_evil[3],
        reorg_prev_checkpoint_txid=txs_evil[3],
        reorg_prev_checkpoints_proof=rp_incl_evil,
        reorg_prev_consistency_proof=rp_cons_evil,
    )
    assert res_b_nc.verdict == "REFUSE" and res_b_nc.refusal_code == "LOG_COMPROMISED", f"Vector B NC got {res_b_nc}"
    assert j_b_nc.lookup_closure({"log_id": log_id, "role": "release", "subject_kind": "log"}) is not None

    # --- VECTOR C: Policy TEA upgrade (ex_head at seq=2, upgraded policy TEA at seq=3) permanent brick ---
    j_c = sv.FencedJournal(_h("c1-06-jc"), write_token=1, chain_scope=(NET, GEN))
    assert v.verify_log_checkpoint(cps_hon[0], txs_hon[0], _snap_head(cd_honest, txs_hon, 0), journal=j_c).verdict == "ADMIT"
    assert v.verify_log_checkpoint(cps_hon[1], txs_hon[1], _snap_head(cd_honest, txs_hon, 1), journal=j_c).verdict == "ADMIT"
    # Now policy upgrades TEA to non-terminal tea_seq3 (seq=3). Try advancing to cp5 (seq=5):
    # Attempt 1: head_inclusion_proof for ex_head (leaf_index=1) -> passes L11741, fails L11866 (needs leaf_index=2)!
    hip_idx1 = sl.rfc9162_inclusion_proof(leaves_hon[:4], 1)
    hcp_1_4 = sl.rfc9162_consistency_proof(leaves_hon[:4], 1, 4)
    res_c1 = v.verify_log_checkpoint(
        cps_hon[4], txs_hon[4], sv.ChainView(cd_hon_at5), journal=j_c,
        trusted_epoch_anchor=tea_seq3, head_inclusion_proof=hip_idx1, head_consistency_proof=hcp_1_4,
    )
    # Attempt 2: head_inclusion_proof for tea_seq3 (leaf_index=2) -> fails L11741 (needs leaf_index=1)!
    hip_idx2 = sl.rfc9162_inclusion_proof(leaves_hon[:4], 2)
    hcp_2_4 = sl.rfc9162_consistency_proof(leaves_hon[:4], 2, 4)
    res_c2 = v.verify_log_checkpoint(
        cps_hon[4], txs_hon[4], sv.ChainView(cd_hon_at5), journal=j_c,
        trusted_epoch_anchor=tea_seq3, head_inclusion_proof=hip_idx2, head_consistency_proof=hcp_2_4,
    )
    # Attempt 3: fallback reorg_prev_checkpoint=cp2 + hip_idx2 -> fails L11488 (cp2.seq=2 < tea_seq3.seq=3)!
    res_c3 = v.verify_log_checkpoint(
        cps_hon[4], txs_hon[4], sv.ChainView(cd_hon_at5), journal=j_c,
        trusted_epoch_anchor=tea_seq3, head_inclusion_proof=hip_idx2, head_consistency_proof=hcp_2_4,
        reorg_prev_checkpoint=cps_hon[1], reorg_prev_checkpoint_txid=txs_hon[1],
        reorg_prev_checkpoints_proof=hip_idx1, reorg_prev_consistency_proof=hcp_1_4,
    )
    assert res_c1.refusal_code == "CHAIN_FRAME_INVALID"
    assert res_c2.refusal_code == "CHAIN_FRAME_INVALID"
    assert res_c3.refusal_code == "CHAIN_FRAME_INVALID"

    print("[PASS] poc_c1_06_nonterminal_tea_reorg_deadlock:")
    print(f"  Vector A (honest reorg under non-terminal TEA=2):     {res_a.verdict} {res_a.refusal_code} (NC no TEA: {res_a_nc.verdict})")
    print(f"  Vector B (equivocation under non-terminal TEA=2):     {res_b.verdict} {res_b.refusal_code}, 0 closures (NC no TEA: {res_b_nc.refusal_code} + closure!)")
    print(f"  Vector C (policy TEA upgrade 2->3 advance to seq=5):  leaf1={res_c1.refusal_code}, leaf2={res_c2.refusal_code}, fallback={res_c3.refusal_code} (permanent brick)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

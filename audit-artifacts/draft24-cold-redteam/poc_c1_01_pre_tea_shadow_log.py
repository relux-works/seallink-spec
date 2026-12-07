#!/usr/bin/env python3
"""PoC C1-01 (F-01, BLOCKER, Class I): 0x14 Pre-TEA Non-Root Ancestor Epoch
(seq >= 2) Shadow-Chain Forgery & Cross-Actor/Cross-Role Anchoring Bypass.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  1. Variant A (Zero-log_seal Rogue Operator Shadow Chain):
     On an L0 -> L1 -> L2 handover lineage with TrustedEpochAnchor pinned on L2
     (ancestor_log_ids=[L0, L1]), verify_log_checkpoint sets
     skip_log_id_recompute=True for pre-TEA non-root epoch L1 at seq >= 2.
     An attacker holding ONLY link.release (zero log_seal key, after L1
     lawfully terminated) creates a 2-tx shadow 0x14 chain from an arbitrary
     new UTXO G_FAKE != G_L1 and gets an unlogged trojanized ReleaseRecord
     ADMITted by Tier1Verifier.verify_release (and Gatekeeper).
  2. Variant B (Zero-Victim-Key Third-Party Anchoring):
     _verify_log_tracked_item:13312 checks only cp_p["log_id"] == log_id,
     omitting cp_p["role"] and cp_p["issuer"]. An unrelated third-party
     attacker owning id/evil-attacker (role="cred", ZERO keys of id/publisher)
     anchors an unpublished/leaked victim ReleaseRecord on a fake L1 seq=2
     shadow chain and gets ADMIT!
  3. Variant C (Fraud-Proof Immunity):
     verify_log_fraud cannot convict L1 for cp_fake_a (returns CHAIN_FRAME_INVALID,
     zero LOG_COMPROMISED closure) because compute_log_id(..., G_FAKE) != L1.
  4. Negative Control:
     Same shadow-UTXO attack at seq == 1 runs compute_log_id and is cleanly
     refused with CHAIN_FRAME_INVALID.
"""
import hashlib
import os
import struct
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW = 1_750_000_000


def mk_key(label: str):
    sk = sl.deterministic_privkey(label)
    return sk, sl.xonly_pubkey(sk), sl.compressed_pubkey(sk)


def dummy_der_sig() -> str:
    r = b"\x01" * 32
    s = b"\x01" * 32
    return (bytes([0x30, 4 + len(r) + len(s), 0x02, len(r)]) + r + bytes([0x02, len(s)]) + s + b"\x01").hex()


def push(b: bytes) -> bytes:
    n = len(b)
    if n == 0:
        return b"\x00"
    if n < 0x4C:
        return bytes([n]) + b
    if n <= 0xFF:
        return bytes([0x4C, n]) + b
    return b"\x4d" + struct.pack("<H", n) + b


def build_firstupdate_script(name: str, val_bytes: bytes, trailing_spk: bytes) -> str:
    return (
        bytes([0x52])
        + push(name.encode("utf-8"))
        + push(b"\x22" * 20)
        + push(val_bytes)
        + bytes([0x6D, 0x6D])
        + trailing_spk
    ).hex()


def main() -> int:
    assert sv.jsonschema_available(), "Strict Draft 2020-12 jsonschema MUST be enabled"

    # Victim publisher keys
    _, _, owner_cpk = mk_key("c1-01-issuer-owner")
    owner_pol = {"kind": "key", "pk": owner_cpk}
    owner_spk_b = sl.compile_script_policy(owner_pol)[0]
    rel_sk, rel_pk, _ = mk_key("c1-01-issuer-release-role")

    # Completely unrelated third-party attacker keys
    _, _, att_owner_cpk = mk_key("c1-01-attacker-owner")
    att_owner_pol = {"kind": "key", "pk": att_owner_cpk}
    att_owner_spk_b = sl.compile_script_policy(att_owner_pol)[0]
    att_cred_sk, att_cred_pk, _ = mk_key("c1-01-attacker-cred-role")

    # Log seals & attacker's unrelated funding UTXO key
    _, _, log0_cpk = mk_key("c1-01-log-seal-0")
    _, _, log1_cpk = mk_key("c1-01-log-seal-1")
    _, _, log2_cpk = mk_key("c1-01-log-seal-2")
    _, _, fake_cpk = mk_key("c1-01-attacker-fake-utxo")

    log0_pol, log1_pol, log2_pol, fake_pol = (
        {"kind": "key", "pk": k} for k in (log0_cpk, log1_cpk, log2_cpk, fake_cpk)
    )
    log0_spk, log1_spk, log2_spk, fake_spk = (
        sl.compile_script_policy(p)[0].hex() for p in (log0_pol, log1_pol, log2_pol, fake_pol)
    )

    blocks = {f"{h:064x}": h for h in range(1, 201)}
    block_times = {str(h): NOW - (200 - h) * 600 for h in range(1, 201)}
    txs: dict = {}

    base_txid = "a" * 64
    txs[base_txid] = {
        "confirmed_height": 1,
        "block_hash": f"{1:064x}",
        "block_time": block_times["1"],
        "inputs": [],
        "outputs": {"0": {"script_pubkey_hex": owner_spk_b.hex(), "value_sat": 100000}},
    }

    def add_funding_tx(txid: str, height: int, spk_hex: str, vout: int = 0, spent_by: str | None = None):
        out = {"script_pubkey_hex": spk_hex, "value_sat": 10000}
        if spent_by is not None:
            out["spent_by_txid"] = spent_by
        txs[txid] = {
            "confirmed_height": height,
            "block_hash": f"{height:064x}",
            "block_time": block_times[str(height)],
            "inputs": [{"prev_txid": base_txid, "prev_vout": 0, "witness": [dummy_der_sig(), owner_cpk]}],
            "outputs": {str(vout): out},
        }

    def add_0x14_tx(
        txid: str,
        height: int,
        prev_txid: str,
        prev_vout: int,
        prev_cpk: str,
        cp_env: dict | None,
        next_spk: str | None,
        spent_v1_by: str | None = None,
        dummy_hash: str | None = None,
    ):
        caddr_hex = sl.content_addr(cp_env) if cp_env is not None else dummy_hash
        assert caddr_hex is not None
        opret_hex = sl.encode_opreturn(0x14, caddr_hex).hex()
        outs = {"0": {"script_pubkey_hex": opret_hex, "value_sat": 0}}
        if next_spk is not None:
            o1 = {"script_pubkey_hex": next_spk, "value_sat": 1000}
            if spent_v1_by is not None:
                o1["spent_by_txid"] = spent_v1_by
            outs["1"] = o1
        txs[txid] = {
            "confirmed_height": height,
            "block_hash": f"{height:064x}",
            "block_time": block_times[str(height)],
            "inputs": [{"prev_txid": prev_txid, "prev_vout": prev_vout, "witness": [dummy_der_sig(), prev_cpk]}],
            "outputs": outs,
        }

    reg_txid, att_reg_txid = "1" * 64, "b" * 64
    iss_pin = {
        "name": "id/publisher",
        "owner_policy": owner_pol,
        "registration": {"txid": reg_txid, "vout": 0},
        "role_policy": {"m": 1, "pks": [rel_pk]},
    }
    att_pin = {
        "name": "id/evil-attacker",
        "owner_policy": att_owner_pol,
        "registration": {"txid": att_reg_txid, "vout": 0},
        "role_policy": {"m": 1, "pks": [att_cred_pk]},
    }

    # Build genuine honest L0 -> L1 -> L2 handover chain
    g0_txid, l0_tx1, l1_tx1, l2_tx1, l2_tx2 = "2" * 64, "3" * 64, "4" * 64, "5" * 64, "6" * 64
    g0_op = {"txid": g0_txid, "vout": 0}
    L0_id = sl.compute_log_id(NET, GEN, "release", "id/publisher", iss_pin["registration"], g0_op)
    cp_L0_1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g0_op, "handover_next_policy": log1_pol, "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": L0_id, "network": NET, "prev_log_outpoint": g0_op,
        "role": "release", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    cp_L0_1 = sl.sign_envelope(cp_L0_1_p, [rel_sk])

    g1_op = {"txid": l0_tx1, "vout": 1}
    L1_id = sl.compute_log_id(
        NET, GEN, "release", "id/publisher", iss_pin["registration"], g1_op,
        predecessor_log_id=L0_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cp_L1_1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g1_op, "handover_next_policy": log2_pol, "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": L1_id, "network": NET, "predecessor_log_id": L0_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": g1_op,
        "role": "release", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    cp_L1_1 = sl.sign_envelope(cp_L1_1_p, [rel_sk])

    g2_op = {"txid": l1_tx1, "vout": 1}
    L2_id = sl.compute_log_id(
        NET, GEN, "release", "id/publisher", iss_pin["registration"], g2_op,
        predecessor_log_id=L1_id, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    cp_L2_1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g2_op, "issuer": iss_pin, "log_id": L2_id, "network": NET,
        "next_log_policy": log2_pol, "next_log_vout": 1, "predecessor_log_id": L1_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": g2_op,
        "role": "release", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_L2_1 = sl.sign_envelope(cp_L2_1_p, [rel_sk])
    sid_L2_1 = sl.checkpoint_state_id(cp_L2_1_p)
    cp_L2_2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.ckpt_leaf(1, sid_L2_1).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g2_op, "issuer": iss_pin, "log_id": L2_id, "network": NET,
        "next_log_policy": log2_pol, "next_log_vout": 1, "predecessor_log_id": L1_id,
        "prev_checkpoint_id": sid_L2_1, "prev_log_outpoint": {"txid": l2_tx1, "vout": 1},
        "role": "release", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_L2_2 = sl.sign_envelope(cp_L2_2_p, [rel_sk])

    add_funding_tx(g0_txid, 10, log0_spk, 0, spent_by=l0_tx1)
    add_0x14_tx(l0_tx1, 20, g0_txid, 0, log0_cpk, cp_L0_1, log1_spk, spent_v1_by=l1_tx1)
    add_0x14_tx(l1_tx1, 30, l0_tx1, 1, log1_cpk, cp_L1_1, log2_spk, spent_v1_by=l2_tx1)
    add_0x14_tx(l2_tx1, 40, l1_tx1, 1, log2_cpk, cp_L2_1, log2_spk, spent_v1_by=l2_tx2)
    add_0x14_tx(l2_tx2, 150, l2_tx1, 1, log2_cpk, cp_L2_2, log2_spk, spent_v1_by=None)

    # Policy-pinned TrustedEpochAnchor on L2 (with ancestor_log_ids=[L0, L1])
    tea = {
        "ancestor_log_ids": [L0_id, L1_id],
        "checkpoint_state_id": sid_L2_1,
        "checkpoint_txid": l2_tx1,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": g2_op,
        "issuer_name": "id/publisher",
        "issuer_registration": iss_pin["registration"],
        "log_id": L2_id,
        "log_root_height": 20,
        "next_log_policy": log2_pol,
        "next_log_vout": 1,
        "predecessor_log_id": L1_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
        "root_log_id": L0_id,
        "seq": 1,
        "terminal": False,
    }

    # Unlogged / trojanized release targeting already-terminated pre-TEA epoch L1
    art_id = {"digest": "e" * 64, "scheme": "sha256"}
    target_sha = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode(art_id)).hex()
    evil_rel_p = {
        "artifact_identity": art_id, "genesis": GEN, "issuer": iss_pin,
        "lifecycle": "log_tracked", "log_id": L1_id, "network": NET,
        "product_id": "org.example/wallet", "release_seq": 99,
        "released_at": NOW - 3600, "target_sha256": target_sha,
        "type": "seallink-release/1", "version_str": "1.0.0-trojan",
    }
    evil_rel = sl.sign_envelope(evil_rel_p, [rel_sk])
    evil_leaf = sl.log_entry_digest(0x01, sl.content_addr(evil_rel))
    evil_batch_root, evil_batch_proofs = sl.build_log_batch_root([evil_leaf])

    # Variant A: Shadow L1 seq=2 from unrelated G_FAKE (zero log_seal key!)
    g_fake_txid, fake_tx1, fake_tx2 = "f" * 64, "d" * 64, "e" * 64
    g_fake_op = {"txid": g_fake_txid, "vout": 0}
    cp_fake_a_p = {
        "batch_count": 1, "batch_root": evil_batch_root, "checkpoints_root": "9" * 64,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g_fake_op, "issuer": iss_pin, "log_id": L1_id, "network": NET,
        "next_log_policy": fake_pol, "next_log_vout": 1, "predecessor_log_id": L0_id,
        "prev_checkpoint_id": "8" * 64, "prev_log_outpoint": {"txid": fake_tx1, "vout": 1},
        "role": "release", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_fake_a = sl.sign_envelope(cp_fake_a_p, [rel_sk])
    add_funding_tx(g_fake_txid, 130, fake_spk, 0, spent_by=fake_tx1)
    add_0x14_tx(fake_tx1, 140, g_fake_txid, 0, fake_cpk, None, fake_spk, spent_v1_by=fake_tx2, dummy_hash="7" * 64)
    add_0x14_tx(fake_tx2, 145, fake_tx1, 1, fake_cpk, cp_fake_a, fake_spk, spent_v1_by=None)

    # Variant B: Unrelated third-party attacker id/evil-attacker (role="cred", ZERO victim keys!)
    g_fake_b_txid, fake_b_tx1, fake_b_tx2 = "1f" * 32, "1d" * 32, "1e" * 32
    g_fake_b_op = {"txid": g_fake_b_txid, "vout": 0}
    cp_fake_b_p = {
        "batch_count": 1, "batch_root": evil_batch_root, "checkpoints_root": "9" * 64,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g_fake_b_op, "issuer": att_pin, "log_id": L1_id, "network": NET,
        "next_log_policy": fake_pol, "next_log_vout": 1, "predecessor_log_id": L0_id,
        "prev_checkpoint_id": "8" * 64, "prev_log_outpoint": {"txid": fake_b_tx1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_fake_b = sl.sign_envelope(cp_fake_b_p, [att_cred_sk])
    add_funding_tx(g_fake_b_txid, 130, fake_spk, 0, spent_by=fake_b_tx1)
    add_0x14_tx(fake_b_tx1, 140, g_fake_b_txid, 0, fake_cpk, None, fake_spk, spent_v1_by=fake_b_tx2, dummy_hash="7" * 64)
    add_0x14_tx(fake_b_tx2, 145, fake_b_tx1, 1, fake_cpk, cp_fake_b, fake_spk, spent_v1_by=None)

    # Negative control: seq=1 on G_FAKE (compute_log_id IS enforced)
    cp_fake_1_p = {
        "batch_count": 1, "batch_root": evil_batch_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": g_fake_op, "issuer": iss_pin, "log_id": L1_id, "network": NET,
        "next_log_policy": fake_pol, "next_log_vout": 1, "predecessor_log_id": L0_id,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": g_fake_op,
        "role": "release", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_fake_1 = sl.sign_envelope(cp_fake_1_p, [rel_sk])
    fake_tx1_ctrl = "c" * 64
    add_0x14_tx(fake_tx1_ctrl, 140, g_fake_txid, 0, fake_cpk, cp_fake_1, fake_spk, spent_v1_by=None)

    nv_pub_b = sl.jcs_encode({"link": {"release": rel_pk}})
    nv_att_b = sl.jcs_encode({"link": {"cred": att_cred_pk}})
    tip_hash = f"{200:064x}"
    chain = sv.ChainView({
        "network": NET, "genesis": GEN, "tip_height": 200, "tip_hash": tip_hash,
        "tip_header_time": NOW, "tip_first_sight": NOW, "now": NOW, "clock_watermark": NOW - 60,
        "in_ibd": False, "txindex": True, "node_reachable": True, "best_header_height": 200,
        "blocks": blocks, "block_times": block_times, "txs": txs,
        "names": {
            "id/publisher": {
                "registration": iss_pin["registration"], "owner_policy": owner_pol,
                "value": nv_pub_b.decode(), "last_update_height": 5,
                "history_truncated": False, "history_available": True,
                "updates": [{
                    "confirmed_height": 5, "block_hash": f"{5:064x}", "txid": reg_txid, "vout": 0,
                    "op": "NAME_FIRSTUPDATE", "owner_policy": owner_pol, "value": nv_pub_b.decode(),
                    "output_script_hex": build_firstupdate_script("id/publisher", nv_pub_b, owner_spk_b),
                    "owner_authored": True, "firstupdate_self_funded": True, "prev_owner_sighash_all": True,
                }],
            },
            "id/evil-attacker": {
                "registration": att_pin["registration"], "owner_policy": att_owner_pol,
                "value": nv_att_b.decode(), "last_update_height": 5,
                "history_truncated": False, "history_available": True,
                "updates": [{
                    "confirmed_height": 5, "block_hash": f"{5:064x}", "txid": att_reg_txid, "vout": 0,
                    "op": "NAME_FIRSTUPDATE", "owner_policy": att_owner_pol, "value": nv_att_b.decode(),
                    "output_script_hex": build_firstupdate_script("id/evil-attacker", nv_att_b, att_owner_spk_b),
                    "owner_authored": True, "firstupdate_self_funded": True, "prev_owner_sighash_all": True,
                }],
            },
        },
        "comparison_peers": [{"id": "peer1", "healthy": True, "height": 200, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "consistent": True,
            "start": {"height": 200, "hash": tip_hash},
            "end": {"height": 200, "hash": tip_hash},
        },
    })

    rel_oid = sl.object_id(evil_rel_p)
    smt_proof = sl.smt_prove({}, f"rel:{rel_oid}|*")
    v = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True)

    # POSITIVE EXPLOIT A: Zero-log_seal shadow chain on terminated pre-TEA L1 (seq=2)
    res_a = v.verify_release(
        evil_rel,
        chain,
        log_ctx={
            "batch_proof": evil_batch_proofs[evil_leaf],
            "checkpoint": cp_fake_a,
            "checkpoint_txid": fake_tx2,
            "head_checkpoint": cp_L2_2,
            "head_checkpoint_txid": l2_tx2,
            "smt_proof": smt_proof,
        },
        trusted_epoch_anchor=tea,
    )
    assert res_a.verdict == "ADMIT", f"Expected Variant A ADMIT, got {res_a}"

    # POSITIVE EXPLOIT B: Unrelated id/evil-attacker (role="cred") anchoring victim release
    res_b = v.verify_release(
        evil_rel,
        chain,
        log_ctx={
            "batch_proof": evil_batch_proofs[evil_leaf],
            "checkpoint": cp_fake_b,
            "checkpoint_txid": fake_b_tx2,
            "head_checkpoint": cp_L2_2,
            "head_checkpoint_txid": l2_tx2,
            "smt_proof": smt_proof,
        },
        trusted_epoch_anchor=tea,
    )
    assert res_b.verdict == "ADMIT", f"Expected Variant B ADMIT, got {res_b}"

    # POSITIVE EXPLOIT C: verify_log_fraud cannot convict L1 for cp_fake_a (Mode 4)
    j = sv.FencedJournal(hashlib.sha256(b"j-c1-01").hexdigest(), write_token=1, chain_scope=(NET, GEN))
    fraud_obj = {
        "cp_next": cp_fake_a,
        "cp_next_txid": fake_tx2,
        "cp_prev": cp_L1_1,
        "cp_prev_txid": l1_tx1,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": g_fake_op,
        "log_id": L1_id,
        "network": NET,
        "predecessor_chain": [{"checkpoint": cp_L0_1, "checkpoint_txid": l0_tx1}],
        "predecessor_log_id": L0_id,
        "role": "release",
        "type": "seallink-log-fraud/1",
    }
    res_fraud = v.verify_log_fraud(fraud_obj, chain, journal=j)
    assert res_fraud.verdict == "REFUSE" and res_fraud.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Expected fraud immunity CHAIN_FRAME_INVALID, got {res_fraud}"
    )
    assert j.lookup_closure({"log_id": L1_id, "role": "release", "subject_kind": "log"}) is None

    # NEGATIVE CONTROL: Same shadow UTXO at seq=1 fails compute_log_id -> CHAIN_FRAME_INVALID
    res_ctrl = v.verify_release(
        evil_rel,
        chain,
        log_ctx={
            "batch_proof": evil_batch_proofs[evil_leaf],
            "checkpoint": cp_fake_1,
            "checkpoint_txid": fake_tx1_ctrl,
            "head_checkpoint": cp_L2_2,
            "head_checkpoint_txid": l2_tx2,
            "smt_proof": smt_proof,
        },
        trusted_epoch_anchor=tea,
    )
    assert res_ctrl.verdict == "REFUSE" and res_ctrl.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Expected negative control CHAIN_FRAME_INVALID, got {res_ctrl}"
    )

    print("[PASS] poc_c1_01_pre_tea_shadow_log:")
    print(f"  Variant A (zero-log_seal shadow L1 seq=2):          {res_a.verdict}")
    print(f"  Variant B (unrelated id/evil-attacker role=cred):   {res_b.verdict}")
    print(f"  Variant C (verify_log_fraud cannot convict L1):     {res_fraud.verdict} {res_fraud.refusal_code}")
    print(f"  Negative Control (seq=1 with G_FAKE):               {res_ctrl.verdict} {res_ctrl.refusal_code}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

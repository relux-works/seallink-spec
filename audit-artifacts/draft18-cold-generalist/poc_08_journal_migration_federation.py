#!/usr/bin/env python3
"""
PoC 08: Stateful Journal Integrity & Pre-Auth Mutation Bugs:
  1. Honest RBF / Reorg at Non-Power-of-Two `seq` Wipes `checkpoints_peaks[]`,
     Silently Disabling Incremental `checkpoints_root` Fraud Detection (`LOG_COMPROMISED`).
     - tools/seallink_verifier.py:8284-8291
  2. Unauthenticated Journal Poisoning in `verify_federation_disclosure`:
     `evaluate_seal(..., journal=journal)` runs at L13897 BEFORE grant signature
     verification (L13981), allowing an attacker with ANY forged/unsigned grant
     pointing to a spent UTXO to write durable closures & advance CAS witness `pos`.
     - tools/seallink_verifier.py:13897-13985
  3. Pre-Auth Journal Mutation in `verify_migration(mode="activate")`:
     `_commit_manifest_head` commits `source_executor`'s manifest head to `journal`
     at L13563 BEFORE verifying `inventory_sha256`, `fencing_statement`,
     `predecessor_grant_seals`, `holder_assent`, or `dest_accept_stmt`.
     - tools/seallink_verifier.py:13562-13566
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ALL_OPTIONAL_MODULES,
    ChainView,
    FencedJournal,
    Tier1Verifier,
    make_segwit_input,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(f"poc08:{label}".encode("utf-8")).hex()


def bh(h: int, salt: str = "") -> str:
    return h32(f"blk-{h}-{salt}")


def kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc08:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    owner_pol = {"kind": "key", "pk": pk33}
    p2wpkh_spk = sl.compile_script_policy(owner_pol)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "owner_pol": owner_pol, "p2wpkh_spk": p2wpkh_spk}


def make_chain(tip_h: int = 750000, now: int = 1750000000) -> dict[str, Any]:
    tip_hash = bh(tip_h)
    return {
        "network": "main",
        "genesis": GENESIS,
        "tip_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": now - 60,
        "tip_median_time_past": now - 120,
        "tip_first_sight": now - 30,
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "now": now,
        "clock_watermark": now - 100,
        "observation_bracket": {
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h},
            "end": {"hash": tip_hash, "height": tip_h},
        },
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "blocks": {bh(h): h for h in range(tip_h - 3000, tip_h + 1)},
        "block_times": {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)},
        "names": {},
        "name_registrations": {},
        "txs": {},
    }


def add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], *, first_h: int, upd_h: int) -> str:
    spk = sl.compile_script_policy(owner_pol)[0]
    val_b = sl.jcs_encode(val_obj)
    fu_script = sl.encode_name_output("NAME_FIRSTUPDATE", spk, name=name.encode("utf-8"), rand=b"\x44" * 20, value=val_b).hex()
    u_script = sl.encode_name_output("NAME_UPDATE", spk, name=name.encode("utf-8"), value=val_b).hex()
    u_txid = h32(f"{name}-upd-{upd_h}")
    rec = {
        "registration": reg,
        "history_truncated": False,
        "updates": [
            {
                "txid": reg["txid"], "vout": reg["vout"], "op": "NAME_FIRSTUPDATE",
                "confirmed_height": first_h, "block_hash": bh(first_h), "block_time": ch["block_times"][str(first_h)],
                "output_script_hex": fu_script, "owner_policy": owner_pol, "firstupdate_self_funded": True,
            },
            {
                "txid": u_txid, "vout": 0, "op": "NAME_UPDATE",
                "confirmed_height": upd_h, "block_hash": bh(upd_h), "block_time": ch["block_times"][str(upd_h)],
                "output_script_hex": u_script, "owner_policy": owner_pol,
                "prev_input": {"txid": reg["txid"], "vout": reg["vout"], "witness_policy": owner_pol, "sighash_bytes": [0x01]},
            },
        ],
    }
    ch["names"][name] = rec
    ch["name_registrations"][name] = [rec]
    return u_txid


def w_input(prev_txid: str, prev_vout: int, key_info: dict[str, Any]) -> dict[str, Any]:
    return make_segwit_input(prev_txid, prev_vout, witness_extra=[key_info["pk33"]], prevout_script_pubkey_hex=key_info["p2wpkh_spk"])


def add_tx(ch: dict[str, Any], txid: str, height: int, outputs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None, opreturn_hex: str | None = None, block_hash_override: str | None = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    bhash = block_hash_override or bh(height)
    ch["txs"][txid] = {
        "txid": txid, "version": 2, "confirmed_height": height, "block_hash": bhash,
        "block_time": ch["block_times"][str(height)], "in_mempool": False,
        "inputs": inputs or [], "outputs": outs,
    }


def main() -> None:
    v = Tier1Verifier(enabled_modules=ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)

    # ------------------------------------------------------------------
    # 1. Honest RBF / Reorg at seq=4 wipes checkpoints_peaks -> []
    #    and silently disables incremental checkpoints_root fraud check at seq=5!
    # ------------------------------------------------------------------
    print("=== 1. Honest reorg/RBF at seq=4 wipes checkpoints_peaks & disables seq=5 fraud check ===")
    ch1 = make_chain(tip_h=750000)
    k_o, k_n, k_s = kp("log-o"), kp("log-n"), kp("log-s")
    n_reg = {"txid": h32("log-fu"), "vout": 0}
    n_pin = {"name": "id/logop", "owner_policy": k_o["owner_pol"], "registration": n_reg, "role_policy": {"m": 1, "pks": [k_n["xonly"]]}}
    add_name(ch1, "id/logop", n_reg, k_o["owner_pol"], {"link": {"notary": k_n["xonly"]}}, first_h=748000, upd_h=748100)

    fund_tx = h32("log-fund")
    gen_tx = h32("log-gen")
    gen_op = {"txid": gen_tx, "vout": 0}
    lid = sl.compute_log_id("main", GENESIS, "notary", "id/logop", n_reg, gen_op)
    add_tx(ch1, fund_tx, 748900, {"0": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 2000, "spent_by_txid": gen_tx}})
    add_tx(ch1, gen_tx, 749000, {"0": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_input(fund_tx, 0, k_s)])

    j1 = FencedJournal(h32("j-peaks"), chain_scope=("main", GENESIS))
    leaves: list[bytes] = []
    prev_op = gen_op
    prev_sid: str | None = None
    prev_tx = gen_tx
    prev_vout = 0
    cp4_p: dict[str, Any] = {}
    tx_by_seq: dict[int, str] = {}

    for seq in (1, 2, 3, 4):
        croot = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(leaves).hex()
        cp_p: dict[str, Any] = {
            "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": croot,
            "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": GENESIS, "genesis_seal_outpoint": gen_op, "issuer": n_pin,
            "log_id": lid, "network": "main", "next_log_policy": k_s["owner_pol"], "next_log_vout": 1,
            "prev_log_outpoint": prev_op, "role": "notary", "seq": seq, "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if prev_sid is not None:
            cp_p["prev_checkpoint_id"] = prev_sid
        cp_env = sl.sign_envelope(cp_p, [k_n["sk"]])
        tx_s = h32(f"tx-seq-{seq}")
        ch1["txs"][prev_tx]["outputs"][str(prev_vout)]["spent_by_txid"] = tx_s
        add_tx(ch1, tx_s, 749000 + seq * 10, {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}}, inputs=[w_input(prev_tx, prev_vout, k_s)], opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex())
        r_s = v.verify_log_checkpoint(cp_env, tx_s, ChainView(ch1), journal=j1)
        assert r_s.verdict == "ADMIT", r_s
        sid = sl.checkpoint_state_id(cp_p)
        leaves.append(sl.ckpt_leaf(seq, sid))
        prev_op = {"txid": tx_s, "vout": 1}
        prev_sid = sid
        prev_tx = tx_s
        prev_vout = 1
        tx_by_seq[seq] = tx_s
        if seq == 4:
            cp4_p = copy.deepcopy(cp_p)

    peaks_before = list(j1.log_heads[lid]["checkpoints_peaks"])
    print(f"1a. At seq=4 before reorg: len(checkpoints_peaks)={len(peaks_before)} (popcount(3)==2)")
    assert len(peaks_before) == 2

    # Honest reorg orphans block 749040 -> seq=4 re-confirms with IDENTICAL checkpoint_state_id in new block bh(749040, 'fork')!
    ch1_reorg = copy.deepcopy(ch1)
    old_b40 = bh(749040)
    new_b40 = bh(749040, "fork")
    del ch1_reorg["blocks"][old_b40]
    ch1_reorg["blocks"][new_b40] = 749040
    cp4_reorg_env = sl.sign_envelope(cp4_p, [k_n["sk"]])
    tx_seq4_reorg = h32("tx-seq-4-reorg")
    del ch1_reorg["txs"][tx_by_seq[4]]
    ch1_reorg["txs"][tx_by_seq[3]]["outputs"]["1"]["spent_by_txid"] = tx_seq4_reorg
    add_tx(
        ch1_reorg, tx_seq4_reorg, 749040,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(tx_by_seq[3], 1, k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp4_reorg_env)).hex(),
        block_hash_override=new_b40,
    )
    r_reorg = v.verify_log_checkpoint(cp4_reorg_env, tx_seq4_reorg, ChainView(ch1_reorg), journal=j1)
    assert r_reorg.verdict == "ADMIT", r_reorg
    peaks_after = list(j1.log_heads[lid]["checkpoints_peaks"])
    print(f"1b. After honest reorg at seq=4 (identical checkpoint_state_id): len(checkpoints_peaks)={len(peaks_after)} (WIPED to []!)")
    assert peaks_after == []

    # Now seq=5 commits a CORRUPT checkpoints_root = "aa"*32 (forging history!) — should trigger LOG_COMPROMISED, yet ADMITS!
    cp5_bad_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": "aa" * 32,  # CORRUPTED checkpoints_root!
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": GENESIS, "genesis_seal_outpoint": gen_op, "issuer": n_pin,
        "log_id": lid, "network": "main", "next_log_policy": k_s["owner_pol"], "next_log_vout": 1,
        "prev_checkpoint_id": sl.checkpoint_state_id(cp4_p),
        "prev_log_outpoint": {"txid": tx_seq4_reorg, "vout": 1},
        "role": "notary", "seq": 5, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp5_bad_env = sl.sign_envelope(cp5_bad_p, [k_n["sk"]])
    tx_seq5 = h32("tx-seq-5-forged-croot")
    ch1_reorg["txs"][tx_seq4_reorg]["outputs"]["1"]["spent_by_txid"] = tx_seq5
    add_tx(
        ch1_reorg, tx_seq5, 749050,
        {"1": {"script_pubkey_hex": k_s["p2wpkh_spk"], "value_sat": 1000}},
        inputs=[w_input(tx_seq4_reorg, 1, k_s)],
        opreturn_hex=sl.encode_opreturn(0x14, sl.content_addr(cp5_bad_env)).hex(),
    )
    r_seq5 = v.verify_log_checkpoint(cp5_bad_env, tx_seq5, ChainView(ch1_reorg), journal=j1)
    print(f"1c. Corrupted seq=5 checkpoints_root='aa'*32 after reorg wipe: verdict={r_seq5.verdict} refusal={r_seq5.refusal_code} (expected LOG_COMPROMISED!)")
    assert r_seq5.verdict == "ADMIT", r_seq5

    # ------------------------------------------------------------------
    # 2. Unauthenticated journal poisoning in verify_federation_disclosure
    # ------------------------------------------------------------------
    print("\n=== 2. Unauthenticated journal poisoning in verify_federation_disclosure ===")
    ch2 = make_chain(tip_h=750000)
    k_vic_o, k_vic_g = kp("vic-o"), kp("vic-g")
    k_atk = kp("attacker")
    k_exec = kp("exec")
    k_sp = kp("spent-seal")
    vic_reg = {"txid": h32("vic-fu"), "vout": 0}
    add_name(ch2, "id/victim", vic_reg, k_vic_o["owner_pol"], {"link": {"grant": k_vic_g["xonly"]}}, first_h=748000, upd_h=748100)

    # Any spent UTXO on chain
    s_fund = h32("s-fund")
    s_tx = h32("s-tx")
    s_spend = h32("s-spend")
    add_tx(ch2, s_fund, 748900, {"0": {"script_pubkey_hex": k_sp["p2wpkh_spk"], "value_sat": 2000, "spent_by_txid": s_tx}})
    add_tx(ch2, s_tx, 749000, {"0": {"script_pubkey_hex": k_sp["p2wpkh_spk"], "value_sat": 1000, "spent_by_txid": s_spend}}, inputs=[w_input(s_fund, 0, k_sp)])
    add_tx(ch2, s_spend, 749100, {"0": {"script_pubkey_hex": k_sp["p2wpkh_spk"], "value_sat": 500}}, inputs=[w_input(s_tx, 0, k_sp)])

    # Attacker signs a COMPLETELY FORGED grant with k_atk (NOT id/victim's link.grant key!)
    forged_gp = {
        "capabilities": [
            {
                "action": "mail/read",
                "quotas": [{"kind": "seallink/count", "max": "10", "resource": "mail/read", "unit": "calls", "window": "term"}],
                "target": "inbox",
            }
        ],
        "executor": {"key": k_exec["xonly"], "name": "id/exec"},
        "genesis": GENESIS,
        "issuer": {"name": "id/victim", "owner_policy": k_vic_o["owner_pol"], "registration": vic_reg, "role_policy": {"m": 1, "pks": [k_vic_g["xonly"]]}},
        "network": "main",
        "not_after_height": 755000,
        "not_before_height": 749000,
        "recent_block": bh(749000),
        "recipient": {"key": k_atk["xonly"], "mode": "key"},
        "revocation": {
            "construction": "W",
            "kind": "revocable",
            "mode": "seal",
            "seal": {"script_policy": k_sp["owner_pol"], "txid": s_tx, "vout": 0},
        },
        "type": "seallink-grant/1",
    }
    forged_grant_env = sl.sign_envelope(forged_gp, [k_atk["sk"]])  # INVALID SIGNATURE for id/victim!

    j2 = FencedJournal(h32("j-fed"), chain_scope=("main", GENESIS))
    pos_before = j2.pos
    r_fed = v.verify_federation_disclosure(
        policy={"local_executor": {"key": k_exec["xonly"], "name": "id/exec"}, "trusted_peers": ["peer-x"]},
        peer_ctx={"phase": "screening", "peer_id": "peer-x"},
        grant_env=forged_grant_env,
        chain=ChainView(ch2),
        journal=j2,
    )
    print(f"2a. Forged grant (wrong sig!) -> verdict={r_fed.verdict} refusal={r_fed.refusal_code}")
    print(f"2b. Journal mutated BEFORE signature check! pos: {pos_before} -> {j2.pos}, entries={len(j2.entries)}, closures={len(j2.closures)}")
    assert r_fed.refusal_code == "SEAL_SPENT"
    assert j2.pos > pos_before and len(j2.closures) >= 1

    # ------------------------------------------------------------------
    # 3. Pre-auth manifest-head journal mutation in verify_migration(mode="activate")
    # ------------------------------------------------------------------
    print("\n=== 3. Pre-auth manifest-head journal mutation in verify_migration(mode='activate') ===")
    ch3 = make_chain(tip_h=750000)
    k_src_o, k_src_r = kp("src-o"), kp("src-r")
    k_dst_o = kp("dst-o")
    k_hld_o = kp("hld-o")
    src_reg = {"txid": h32("src-fu"), "vout": 0}
    dst_reg = {"txid": h32("dst-fu"), "vout": 0}
    hld_reg = {"txid": h32("hld-fu"), "vout": 0}
    src_pin = {"name": "id/src-exec", "owner_policy": k_src_o["owner_pol"], "registration": src_reg}
    dst_pin = {"name": "id/dst-exec", "owner_policy": k_dst_o["owner_pol"], "registration": dst_reg}
    hld_pin = {"name": "id/holder", "owner_policy": k_hld_o["owner_pol"], "registration": hld_reg}

    src_man = {
        "network": "main",
        "owner": "id/src-exec",
        "seq": 1,
        "service": {
            "actions": ["mail/read"],
            "endpoint": "https://mail.example.com/seallink",
            "receipt_key": k_src_r["xonly"],
            "service_type": "mail",
        },
        "type": "seallink-manifest/1",
    }
    src_man_sha = sl.sha256(sl.jcs_encode(src_man)).hex()
    add_name(ch3, "id/src-exec", src_reg, k_src_o["owner_pol"], {"m": {"h": src_man_sha, "s": 1}}, first_h=748000, upd_h=748100)
    add_name(ch3, "id/dst-exec", dst_reg, k_dst_o["owner_pol"], {}, first_h=748000, upd_h=748100)
    add_name(ch3, "id/holder", hld_reg, k_hld_o["owner_pol"], {}, first_h=748000, upd_h=748100)

    mig_p = {
        "dest_executor": dst_pin,
        "genesis": GENESIS,
        "holder": hld_pin,
        "inventory_sha256": h32("wrong-inventory"),  # Will FAIL inventory check AFTER manifest-head commit!
        "issued_at": ch3["now"] - 10,
        "journal_commitment": h32("j-comm"),
        "journal_pos": 1,
        "label": "primary",
        "migration_id": h32("mig-1"),
        "network": "main",
        "outstanding_exposure": [],
        "service_type": "mail",
        "source_executor": src_pin,
        "type": "seallink-migration/1",
    }
    mig_env = sl.sign_envelope(mig_p, [k_src_r["sk"]])
    bad_export = {
        "inventory": {
            "holder_name": "id/holder",
            "items": [],
            "label": "primary",
            "migration_id": h32("mig-1"),
            "service_type": "mail",
        },
        "source_journal_commitment": h32("j-comm"),
        "source_journal_pos": 1,
    }
    j3 = FencedJournal(h32("j-mig"), chain_scope=("main", GENESIS))
    pos3_before = j3.pos
    r_mig = v.verify_migration(
        mig_env, bad_export, j3, ChainView(ch3),
        presented_manifests={src_man_sha: src_man},
        mode="activate",
        local_executor_pin=dst_pin,
    )
    print(f"3a. Rejected migration (no holder_assent / bad inventory_sha256): verdict={r_mig.verdict} refusal={r_mig.refusal_code}")
    print(f"3b. Destination journal mutated BEFORE refusing! pos: {pos3_before} -> {j3.pos}, manifest_heads={list(j3.manifest_heads.keys())}")
    assert r_mig.refusal_code == "SERVICE_MIGRATION_INVALID"
    assert j3.pos == pos3_before + 1 and len(j3.manifest_heads) == 1

    print("\nPOC 08 CONFIRMED: all 3 stateful journal integrity & pre-auth mutation bugs reproduced!")


if __name__ == "__main__":
    main()

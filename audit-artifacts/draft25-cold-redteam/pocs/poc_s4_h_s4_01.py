#!/usr/bin/env python3
"""PoC for H-S4-01 (Class II — HIGH): Same-Epoch Pre-TEA Branch (i) Spec-vs-Code Split
(Unauthenticated Dust 0x14 Re-Anchoring vs Pruned-Chain UTXO Walk).

Normative Citations:
  - spec/SPEC-05-contracts-and-credentials.md §6 item 1 (line 155, Branch (i)):
      "(i) Same epoch (cp_item.log_id == anchor.log_id and cp_item.seq <= anchor.seq):
       authenticated via valid RFC 9162 checkpoints_proof into head_checkpoint.checkpoints_root ...
       PLUS confirmed 0x14 transaction on the active chain at h_item <= h_head and valid link.<role>
       signature at h_item (without requiring a UTXO chain walk through anchor)"
  - tools/seallink_verifier.py:
      - _verify_log_tracked_item (L13707-13723) -> verify_log_checkpoint(..., _allow_historical_below_head=True)
      - _verify_0x14_tx_layout_and_spend (L11591 -> L10473-10481) checks prev_log_outpoint spend
      - _verify_0x14_utxo_chain (L11840-11862) STILL walks all the way to genesis_seal_outpoint!

What this PoC proves empirically (strict Draft 2020-12 JSON Schema validation ON):
  1. Positive Clean-Room Spec Divergence (Dust 0x14 Re-Anchoring):
     - An honest credential `cred_1` was anchored in `cp_2` (seq=2, h=749002) BEFORE `TEA` (seq=3, h=749003)
       and head `cp_4` (seq=4, h=749010).
     - An unauthenticated attacker (zero keys) copies public bytes of `cp_2` and broadcasts a dust Profile-W
       tx `T_dust` at h=749008 (AFTER TEA, h_TEA < h_dust <= h_head!) carrying `0x14 || content_addr(cp_2)`.
     - Under a literal clean-room implementation of SPEC-05 §6 L155 Branch (i) (which checks `0x14` commitment
       at h_item <= h_head + RFC 9162 `checkpoints_proof` + `link.cred` sig at h_item, WITHOUT re-walking the
       UTXO spine below TEA or checking h_item <= h_TEA), `T_dust` PASSES all spec Branch (i) predicates and
       shifts `h_anchor` / `h_intro` from 749002 to 749008 (> h_TEA=749003)!
  2. Reference Implementation Contrast (Negative Control & Pruned-Chain Split):
     - `tools/seallink_verifier.py` rejects `T_dust` (`CHAIN_FRAME_INVALID`) ONLY via undocumented
       `prev_log_outpoint` spend + full pre-TEA UTXO walk (`L10474`, `L11840`).
     - Conversely, when pre-TEA txs (`tx_1` / `gen_tx`) are pruned from `ChainView` (the explicit operational
       premise of `TrustedEpochAnchor` in SPEC-05 §6 L155), `tools/seallink_verifier.py` REJECTS the 100%
       HONEST `cp_2` (`tx_2` at h=749002) with `CHAIN_FRAME_INVALID`, while admitting `cp_2` when unpruned!
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl
from seallink_verifier import (
    ChainView,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-s4-01:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk,
        "pk33": pk33,
        "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-01-h:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund-tx")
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
            ftx: {
                "block_hash": _bh(tip_h - 2500),
                "block_time": btimes[str(tip_h - 2500)],
                "confirmed_height": tip_h - 2500,
                "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}},
            }
        },
        "_fund_txid": ftx,
        "_fund_k": fk,
    }


def _w_in(ch: dict[str, Any], ptx: str | None = None, pv: int = 0, ki: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = ki or ch["_fund_k"]
    return make_segwit_input(ptx or ch["_fund_txid"], pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def _add_tx(ch: dict[str, Any], txid: str, h: int, outs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None) -> None:
    ch["txs"][txid] = {
        "block_hash": _bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)],
        "outputs": copy.deepcopy(outs),
    }


def _add_name(ch: dict[str, Any], name: str, reg: dict[str, Any], owner_pol: dict[str, Any], val_obj: dict[str, Any], first_h: int = 748000, upd_h: int = 748500) -> None:
    rec = make_name_history(name, reg, owner_pol, val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = _bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec


def _clean_ch(ch: dict[str, Any]) -> ChainView:
    return ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    v = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    ch = _make_chain()
    iss_own = _kp("iss-owner")
    iss_cred = _kp("iss-cred")
    seal_k = _kp("log-seal")
    subj_own = _kp("subj-owner")
    dust_k = _kp("attacker-dust")

    iss_reg = {"txid": _h32("iss-reg"), "vout": 0}
    subj_reg = {"txid": _h32("subj-reg"), "vout": 0}
    _add_name(ch, "id/uni", iss_reg, iss_own["owner_pol"], {"link": {"cred": iss_cred["xonly"]}})
    _add_name(ch, "id/alice", subj_reg, subj_own["owner_pol"], {})

    iss_pin = {
        "name": "id/uni",
        "owner_policy": iss_own["owner_pol"],
        "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [iss_cred["xonly"]]},
    }
    subj_pin = {"name": "id/alice", "owner_policy": subj_own["owner_pol"], "registration": subj_reg}

    # Genesis seal outpoint for L0
    gen_txid = _h32("l0-gen")
    _add_tx(ch, gen_txid, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_txid, "vout": 0}
    l0 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, gen_op)

    # Credential anchored in cp_2 (seq=2, h=749002)
    cred_p = {
        "claims": {"degree": "BS"},
        "credential_kind": "diploma",
        "genesis": GENESIS,
        "issued_at": ch["block_times"]["749002"],
        "issuer": iss_pin,
        "lifecycle": "log_tracked",
        "log_id": l0,
        "network": "main",
        "not_before_height": 749000,
        "subject": {"mode": "name", "name_pin": subj_pin},
        "type": "seallink-credential/1",
    }
    cred_env = sl.sign_envelope(cred_p, [iss_cred["sk"]])
    assert validate_against_schema("schemas/credential.schema.json#/$defs/Credential", cred_env) is None
    cred_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_env))
    broot_2, bproofs_2 = sl.build_log_batch_root([cred_leaf])

    # Build L0 seq=1..4 at h=749001..749004 (head at h=749010)
    leaves: list[bytes] = []
    cps: dict[int, dict[str, Any]] = {}
    txids: dict[int, str] = {}
    heights = {1: 749001, 2: 749002, 3: 749003, 4: 749010}
    prev_op = gen_op
    prev_sid: str | None = None
    cum = 0
    for seq in (1, 2, 3, 4):
        bcount = 1 if seq == 2 else 0
        broot = broot_2 if seq == 2 else sl.EMPTY_BATCH_ROOT
        cum += bcount
        croot = sl.rfc9162_mth(leaves).hex() if leaves else sl.EMPTY_CHECKPOINTS_ROOT
        cp_p: dict[str, Any] = {
            "batch_count": bcount,
            "batch_root": broot,
            "checkpoints_root": croot,
            "cumulative_entries_count": cum,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "genesis": GENESIS,
            "genesis_seal_outpoint": gen_op,
            "issuer": iss_pin,
            "log_id": l0,
            "network": "main",
            "next_log_policy": seal_k["owner_pol"],
            "next_log_vout": 1,
            "prev_log_outpoint": prev_op,
            "role": "cred",
            "seq": seq,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if prev_sid is not None:
            cp_p["prev_checkpoint_id"] = prev_sid
        cp_env = sl.sign_envelope(cp_p, [iss_cred["sk"]])
        assert validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", cp_env) is None
        tid = _h32(f"l0-tx-{seq}")
        opret = sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex()
        _add_tx(
            ch, tid, heights[seq],
            {
                "0": {"script_pubkey_hex": opret, "value_sat": 0},
                "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000},
            },
            inputs=[_w_in(ch, prev_op["txid"], prev_op["vout"], seal_k)],
        )
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = tid
        sid = sl.checkpoint_state_id(cp_p)
        leaves.append(sl.ckpt_leaf(seq, sid))
        cps[seq] = cp_env
        txids[seq] = tid
        prev_op = {"txid": tid, "vout": 1}
        prev_sid = sid

    # Policy-pinned TEA at seq=3 (h_TEA=749003)
    tea = {
        "checkpoint_state_id": sl.checkpoint_state_id(cps[3]["payload"]),
        "checkpoint_txid": txids[3],
        "checkpoints_root": cps[3]["payload"]["checkpoints_root"],
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis_seal_outpoint": gen_op,
        "issuer_name": "id/uni",
        "issuer_registration": iss_reg,
        "log_id": l0,
        "log_root_height": 749001,
        "next_log_policy": seal_k["owner_pol"],
        "next_log_vout": 1,
        "root_log_id": l0,
        "seq": 3,
        "terminal": False,
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea) is None

    # Unauthenticated attacker re-anchors cp_2's public content_addr at h_dust=749008 (> h_TEA=749003!)
    dust_fund = _h32("dust-fund")
    _add_tx(ch, dust_fund, 749007, {"0": {"script_pubkey_hex": dust_k["p2wpkh_spk"], "value_sat": 5000}})
    t_dust = _h32("t-dust-reanchor-cp2")
    _add_tx(
        ch, t_dust, 749008,
        {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cps[2])).hex(), "value_sat": 0}},
        inputs=[_w_in(ch, dust_fund, 0, dust_k)],
    )

    cpr_2_in_4 = sl.rfc9162_inclusion_proof(leaves[:3], 1)
    smt_abs = sl.smt_prove({}, f"cred:{sl.object_id(cred_p)}|*")
    h_inc_3_in_4 = sl.rfc9162_inclusion_proof(leaves[:3], 2)
    h_cons_3_to_4 = sl.rfc9162_consistency_proof(leaves[:3], 2, 3)

    # 1. Verify ALL written SPEC-05 §6 L155 Branch (i) checks PASS on T_dust (h_item = 749008 > h_TEA = 749003!):
    cview = _clean_ch(ch)
    dec_dust = v._decode_opreturn_tx(cview.get_tx(t_dust), chain=cview, expected_action="0x14", expected_commitment=sl.content_addr(cps[2]))
    assert dec_dust is not None, "T_dust carries valid 0x14 || content_addr(cp_2)"
    assert v._tx_satisfies_witness_w(cview.get_tx(t_dust), cview), "T_dust satisfies Witness Profile W"
    h_dust = v._tx_confirmed_height(cview.get_tx(t_dust), cview)
    assert h_dust == 749008 and h_dust <= heights[4] and h_dust > heights[3], "h_TEA < h_dust <= h_head"
    assert sl.rfc9162_verify_inclusion(
        sl.ckpt_leaf(2, sl.checkpoint_state_id(cps[2]["payload"])),
        cpr_2_in_4["leaf_index"], cpr_2_in_4["tree_size"], cpr_2_in_4["hashes"],
        cps[4]["payload"]["checkpoints_root"],
    ), "RFC 9162 checkpoints_proof into head_checkpoint.checkpoints_root passes"
    sig_err_at_dust = v.verify_issuer_role_at_height(
        iss_pin, cps[2], "cred", h_dust, cview, ignore_role_break=True
    )
    assert sig_err_at_dust is None, f"cp_2 link.cred signature validates at shifted h_dust=749008: {sig_err_at_dust}"

    # 2. Contrast with reference tools/seallink_verifier.py:
    #    (a) Rejects T_dust ONLY via undocumented prev_log_outpoint spend check (L10474) + pre-TEA UTXO walk (L11840)
    log_ctx_dust = {
        "batch_proof": bproofs_2[cred_leaf],
        "checkpoint": cps[2],
        "checkpoint_txid": t_dust,
        "checkpoints_proof": cpr_2_in_4,
        "head_checkpoint": cps[4],
        "head_checkpoint_txid": txids[4],
        "head_consistency_proof": h_cons_3_to_4,
        "head_inclusion_proof": h_inc_3_in_4,
        "smt_proof": smt_abs,
    }
    res_dust = v.verify_credential(cred_env, None, cview, log_ctx=log_ctx_dust, trusted_epoch_anchor=tea)
    assert res_dust.verdict == "REFUSE" and res_dust.refusal_code == "CHAIN_FRAME_INVALID", res_dust

    #    (b) Negative control: Honest cp_2 at txids[2] ADMITS on unpruned chain:
    log_ctx_honest = {**log_ctx_dust, "checkpoint_txid": txids[2]}
    res_honest = v.verify_credential(cred_env, None, cview, log_ctx=log_ctx_honest, trusted_epoch_anchor=tea)
    assert res_honest.verdict == "ADMIT", f"Expected honest ADMIT on unpruned chain, got {res_honest}"

    #    (c) Direct Spec-vs-Code Split Proof: Prune pre-TEA tx_1 (keeping tx_2, TEA tx_3, head tx_4) —
    #        SPEC-05 §6 L155 explicitly promises Branch (i) verifies WITHOUT re-walking the UTXO spine below TEA,
    #        yet tools/seallink_verifier.py L11840 walks tx_2 -> tx_1 -> gen_tx and REFUSES honest cp_2!
    ch_pruned = copy.deepcopy(ch)
    del ch_pruned["txs"][txids[1]]
    del ch_pruned["txs"][gen_txid]
    res_pruned = v.verify_credential(cred_env, None, _clean_ch(ch_pruned), log_ctx=log_ctx_honest, trusted_epoch_anchor=tea)
    assert res_pruned.verdict == "REFUSE" and res_pruned.refusal_code == "CHAIN_FRAME_INVALID", res_pruned

    print("PASS H-S4-01 (Class II): Branch (i) dust 0x14 re-anchoring passes all written SPEC-05 §6 L155 predicates "
          "(shifting h_anchor 749002 -> 749008 > h_TEA=749003), while tools/seallink_verifier.py blocks it ONLY via "
          "an undocumented full pre-TEA UTXO walk (L10474/L11840) that breaks pruned-chain TEA verification.")


if __name__ == "__main__":
    main()

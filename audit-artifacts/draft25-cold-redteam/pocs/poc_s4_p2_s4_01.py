#!/usr/bin/env python3
"""PoC for P2-S4-01 (Class I — HIGH, NEW Second-Order Code Bug):
`_verify_state_record_inclusion_height` Leaks Child `predecessor_chain` into Ancestor `cp_intro`,
Bricking Honest Cross-Handover `StateRecordInclusion` Verification on BOTH Warm Journals & Terminal TEAs!

Code Location:
  - tools/seallink_verifier.py:_verify_state_record_inclusion_height (L10982-11039):
      inc_pred_chain = predecessor_chain
      ...
      elif isinstance(predecessor_chain, list) and inc_lid_hint != target_cp["payload"]["log_id"]:
          for p_i, p_e in enumerate(predecessor_chain):
              if p_e["checkpoint"]["payload"]["log_id"] == inc_lid_hint:
                  inc_pred_chain = predecessor_chain[p_i + 1 :] or None
                  break
      # BUG: If `inc_lid_hint` is NOT inside `predecessor_chain` (because it was authenticated via a
      # persisted warm `journal.log_heads[L0]` OR a terminal `TrustedEpochAnchor` at `L1`), the loop
      # never matches and `inc_pred_chain` retains the CHILD epoch's `predecessor_chain` (`[L1_term]` / `[L2_term]`)!
      # Passing that non-empty child `predecessor_chain` into `verify_log_checkpoint(cp_intro)` immediately
      # hits L11689 (`elif predecessor_chain:`) on root L0 or L11653 (`if predecessor_chain:`) on terminal TEA L1
      # -> REFUSE CHAIN_FRAME_INVALID!

What this PoC proves empirically against unmodified tools/seallink_verifier.py (Draft 2020-12 ON):
  1. Honest 3-epoch handover log L0 -> L1 -> L2:
     - Issuer uses `K_old` during L0 (h=749001..749002), rotates `link.cred` from `K_old -> K_new` at h=749003.
     - Credential `C` is issued in L0 seq=1, revoked (`rev1`, state_seq=1) in L0 seq=2 (signed by `K_old`),
       and reinstated (`reinst2`, state_seq=2, signed by `K_old`!) in L0 seq=3 (terminal handover to L1).
     - L1 runs seq=1 (terminal handover to L2), L2 runs seq=1 (head_checkpoint).
     - Verifying `C` at L2 head REQUIRES `state_record_inclusion` pointing to `L0 seq=3` so `reinst2` is
       verified at `h_intro=749002` (where `K_old` was active, before `K_old -> K_new` rotation!).
  2. POSITIVE EXPLOIT / REGRESSION (Warm Journal Handover):
     - Warm verifier has persisted `L0_term` in `journal.log_heads[L0]`.
     - Presenter verifies `C` at `L2 seq=1` with `predecessor_chain = [L1_term]` (the canonical warm
       handover chain stopping at `journal.log_heads[L0]`) and `state_record_inclusion = cp_L0_3`.
     - `tools/seallink_verifier.py` FALSELY REFUSES `CHAIN_FRAME_INVALID` on the 100% honest credential!
  3. POSITIVE EXPLOIT / REGRESSION (Terminal TEA Handover):
     - Cold verifier pins terminal `TEA` at `L0_term` (`handover_next_policy` present).
     - Presenter verifies `C` at `L2 seq=1` with `predecessor_chain = [L1_term]` (stopping at terminal TEA L0)
       and `state_record_inclusion = cp_L0_3`.
     - `tools/seallink_verifier.py` AGAIN FALSELY REFUSES `CHAIN_FRAME_INVALID`!
  4. NEGATIVE CONTROL (Cold Unpinned 2-Hop `predecessor_chain = [L1_term, L0_term]`):
     - Exact same credential, checkpoints, and `state_record_inclusion`, except `L0_term` is included inside
       `predecessor_chain` so the loop matches -> `tools/seallink_verifier.py` returns **ADMIT**!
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
    FencedJournal,
    Tier1Verifier,
    jsonschema_available,
    make_name_history,
    make_segwit_input,
    validate_against_schema,
)

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _kp(seed: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"poc-p2-s4-01:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-p2-s4-01-h:{label}".encode()).hex()


def _bh(h: int) -> str:
    return _h32(f"blk-{h}")


def _make_chain(tip_h: int = 750000, now: int = 1770000000) -> dict[str, Any]:
    blks = {_bh(h): h for h in range(tip_h - 3000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 3000, tip_h + 1)}
    fk = _kp("funder")
    ftx = _h32("fund-tx")
    return {
        "network": "main", "genesis": GENESIS, "tip_height": tip_h, "tip_hash": _bh(tip_h),
        "tip_header_time": now - 60, "tip_first_sight": now - 30, "now": now,
        "clock_watermark": now - 100, "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10], "best_header_height": tip_h,
        "in_ibd": False, "txindex": True, "node_reachable": True,
        "observation_bracket": {"consistent": True, "start": {"height": tip_h, "hash": _bh(tip_h)}, "end": {"height": tip_h, "hash": _bh(tip_h)}},
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": _bh(tip_h), "healthy": True},
        ],
        "blocks": blks, "block_times": btimes, "names": {},
        "txs": {ftx: {"block_hash": _bh(tip_h - 2500), "block_time": btimes[str(tip_h - 2500)], "confirmed_height": tip_h - 2500, "outputs": {"0": {"script_pubkey_hex": fk["p2wpkh_spk"], "value_sat": 1000000}}}},
        "_fund_txid": ftx, "_fund_k": fk,
    }


def _w_in(ch: dict[str, Any], ptx: str | None = None, pv: int = 0, ki: dict[str, Any] | None = None) -> dict[str, Any]:
    ki = ki or ch["_fund_k"]
    return make_segwit_input(ptx or ch["_fund_txid"], pv, sighash=0x01, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["p2wpkh_spk"])


def _add_tx(ch: dict[str, Any], txid: str, h: int, outs: dict[str, Any], *, inputs: list[dict[str, Any]] | None = None) -> None:
    ch["txs"][txid] = {
        "block_hash": _bh(h), "block_time": ch["block_times"][str(h)], "confirmed_height": h,
        "inputs": inputs if inputs is not None else [_w_in(ch)], "outputs": copy.deepcopy(outs),
    }


def _clean_ch(ch: dict[str, Any]) -> ChainView:
    return ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def main() -> None:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    v = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)
    ch = _make_chain()

    iss_own = _kp("iss-owner")
    k_old = _kp("iss-cred-old")
    k_new = _kp("iss-cred-new")
    seal_k = _kp("log-seal")
    subj_own = _kp("subj-owner")

    iss_reg = {"txid": _h32("iss-reg"), "vout": 0}
    subj_reg = {"txid": _h32("subj-reg"), "vout": 0}

    # Issuer uses k_old until h=749003, rotates to k_new at h=749004
    rec_iss = make_name_history(
        "id/uni", iss_reg, iss_own["owner_pol"], {"link": {"cred": k_old["xonly"]}},
        first_height=748000, update_height=748500,
        extra_updates=[{"txid": _h32("iss-rot"), "confirmed_height": 749004, "value": {"link": {"cred": k_new["xonly"]}}, "owner_policy": iss_own["owner_pol"]}],
    )
    for u in rec_iss["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch["block_times"][str(uh)]
    ch["names"]["id/uni"] = rec_iss

    rec_subj = make_name_history("id/alice", subj_reg, subj_own["owner_pol"], {}, first_height=748000, update_height=748500)
    for u in rec_subj["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch["block_times"][str(uh)]
    ch["names"]["id/alice"] = rec_subj

    iss_pin_old = {"name": "id/uni", "owner_policy": iss_own["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [k_old["xonly"]]}}
    iss_pin_new = {"name": "id/uni", "owner_policy": iss_own["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [k_new["xonly"]]}}
    subj_pin = {"name": "id/alice", "owner_policy": subj_own["owner_pol"], "registration": subj_reg}

    l0_gen_tx = _h32("l0-gen")
    _add_tx(ch, l0_gen_tx, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}})
    l0_gen_op = {"txid": l0_gen_tx, "vout": 0}
    l0 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, l0_gen_op)

    def _anchor(cp_p: dict[str, Any], signer_k: dict[str, Any], tid: str, h: int, prev_op: dict[str, Any]) -> tuple[dict[str, Any], str]:
        env = sl.sign_envelope(cp_p, [signer_k["sk"]])
        assert validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", env) is None
        _add_tx(
            ch, tid, h,
            {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
             "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[_w_in(ch, prev_op["txid"], prev_op["vout"], seal_k)],
        )
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = tid
        return env, sl.checkpoint_state_id(cp_p)

    # Credential C issued in L0 seq=1 (h=749001, signed by k_old)
    cred_p = {
        "claims": {"degree": "MS"}, "credential_kind": "diploma", "genesis": GENESIS,
        "issued_at": ch["block_times"]["749001"], "issuer": iss_pin_old, "lifecycle": "log_tracked",
        "log_id": l0, "network": "main", "not_before_height": 749000,
        "subject": {"mode": "name", "name_pin": subj_pin}, "type": "seallink-credential/1",
    }
    cred_env = sl.sign_envelope(cred_p, [k_old["sk"]])
    assert validate_against_schema("schemas/credential.schema.json#/$defs/Credential", cred_env) is None
    cred_leaf = sl.log_entry_digest(0x01, sl.content_addr(cred_env))
    broot_1, bproofs_1 = sl.build_log_batch_root([cred_leaf])
    dk = f"cred:{sl.object_id(cred_p)}|*"

    l0_tx1 = _h32("l0-tx1")
    l0_cp1, l0_sid1 = _anchor({
        "batch_count": 1, "batch_root": broot_1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": l0_gen_op, "issuer": iss_pin_old, "log_id": l0, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": l0_gen_op,
        "role": "cred", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, k_old, l0_tx1, 749001, l0_gen_op)
    l0_c1 = sl.ckpt_leaf(1, l0_sid1)

    # L0 seq=2 (h=749002): revoke C (state_seq=1, signed by k_old)
    rev1 = sl.sign_envelope({
        "denial_key": dk, "genesis": GENESIS, "issuer": iss_pin_old, "log_id": l0,
        "network": "main", "issued_at": ch["block_times"]["749002"], "reason_code": "audit", "role": "cred",
        "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [k_old["sk"]])
    rev1_ca = sl.content_addr(rev1)
    broot_2, _ = sl.build_log_batch_root([sl.log_entry_digest(0x02, rev1_ca)])
    l0_tx2 = _h32("l0-tx2")
    l0_cp2, l0_sid2 = _anchor({
        "batch_count": 1, "batch_root": broot_2, "checkpoints_root": sl.rfc9162_mth([l0_c1]).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.smt_root({dk: rev1_ca}), "genesis": GENESIS,
        "genesis_seal_outpoint": l0_gen_op, "issuer": iss_pin_old, "log_id": l0, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_checkpoint_id": l0_sid1,
        "prev_log_outpoint": {"txid": l0_tx1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, k_old, l0_tx2, 749002, {"txid": l0_tx1, "vout": 1})
    l0_c2 = sl.ckpt_leaf(2, l0_sid2)

    # L0 seq=3 (h=749003, terminal handover): reinstate C (state_seq=2, signed by k_old before rotation!)
    reinst2 = sl.sign_envelope({
        "denial_key": dk, "genesis": GENESIS, "issuer": iss_pin_old, "log_id": l0,
        "network": "main", "prev_record_id": rev1_ca, "issued_at": ch["block_times"]["749003"], "reason_code": "cleared",
        "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [k_old["sk"]])
    reinst2_ca = sl.content_addr(reinst2)
    reinst2_leaf = sl.log_entry_digest(0x03, reinst2_ca)
    broot_3, bproofs_3 = sl.build_log_batch_root([reinst2_leaf])
    dr_reinst2 = sl.smt_root({dk: reinst2_ca})
    l0_tx3 = _h32("l0-tx3")
    l0_cp3, l0_sid3 = _anchor({
        "batch_count": 1, "batch_root": broot_3, "checkpoints_root": sl.rfc9162_mth([l0_c1, l0_c2]).hex(),
        "cumulative_entries_count": 3, "denials_root": dr_reinst2, "genesis": GENESIS,
        "genesis_seal_outpoint": l0_gen_op, "handover_next_policy": seal_k["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin_old, "log_id": l0, "network": "main", "prev_checkpoint_id": l0_sid2,
        "prev_log_outpoint": {"txid": l0_tx2, "vout": 1},
        "role": "cred", "seq": 3, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, k_old, l0_tx3, 749003, {"txid": l0_tx2, "vout": 1})

    # Handover L0 -> L1 seq=1 (h=749005, terminal handover, signed by rotated k_new!)
    l1_gen_op = {"txid": l0_tx3, "vout": 1}
    l1 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, l1_gen_op, predecessor_log_id=l0, predecessor_terminal_denials_root=dr_reinst2)
    l1_tx1 = _h32("l1-tx1")
    l1_cp1, _ = _anchor({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": dr_reinst2, "genesis": GENESIS,
        "genesis_seal_outpoint": l1_gen_op, "handover_next_policy": seal_k["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin_new, "log_id": l1, "network": "main", "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": dr_reinst2, "prev_log_outpoint": l1_gen_op,
        "role": "cred", "seq": 1, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }, k_new, l1_tx1, 749005, l1_gen_op)

    # Handover L1 -> L2 seq=1 (h=749006, head_checkpoint, signed by rotated k_new!)
    l2_gen_op = {"txid": l1_tx1, "vout": 1}
    l2 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, l2_gen_op, predecessor_log_id=l1, predecessor_terminal_denials_root=dr_reinst2)
    l2_tx1 = _h32("l2-tx1")
    l2_cp1, _ = _anchor({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": dr_reinst2, "genesis": GENESIS,
        "genesis_seal_outpoint": l2_gen_op, "issuer": iss_pin_new, "log_id": l2, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l1,
        "predecessor_terminal_denials_root": dr_reinst2, "prev_log_outpoint": l2_gen_op,
        "role": "cred", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, k_new, l2_tx1, 749006, l2_gen_op)

    cview = _clean_ch(ch)
    cpr_l0_1_in_3 = sl.rfc9162_inclusion_proof([l0_c1, l0_c2], 0)
    smt_reinst = sl.smt_prove({dk: reinst2_ca}, dk)
    sri = {
        "batch_proof": bproofs_3[reinst2_leaf],
        "checkpoint": l0_cp3,
        "checkpoint_txid": l0_tx3,
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/StateRecordInclusion", sri) is None

    # NEGATIVE CONTROL: Full cold 2-hop predecessor_chain = [L1_term, L0_term] ADMITS cleanly!
    log_ctx_full_cold = {
        "batch_proof": bproofs_1[cred_leaf],
        "checkpoint": l0_cp1,
        "checkpoint_txid": l0_tx1,
        "checkpoints_proof": cpr_l0_1_in_3,
        "head_checkpoint": l2_cp1,
        "head_checkpoint_txid": l2_tx1,
        "predecessor_chain": [
            {"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1},
            {"checkpoint": l0_cp3, "checkpoint_txid": l0_tx3},
        ],
        "smt_proof": smt_reinst,
        "state_record": reinst2,
        "state_record_inclusion": sri,
    }
    res_cold_ok = v.verify_credential(cred_env, None, cview, log_ctx=log_ctx_full_cold)
    assert res_cold_ok.verdict == "ADMIT", f"Control failed: {res_cold_ok}"

    # POSITIVE BUG #1 (Warm Journal Handover): Persist honest L0_term in FencedJournal,
    # then verify C at L2 head with canonical 1-hop warm predecessor_chain=[L1_term]!
    j = FencedJournal(_h32("j-p2-s4-01"), chain_scope=("main", GENESIS))
    # Persist L0_term cleanly via verify_log_checkpoint on a snapshot where L0_term's vout1 was unspent
    ch_snap = copy.deepcopy(ch)
    del ch_snap["txs"][l0_tx3]["outputs"]["1"]["spent_by_txid"]
    del ch_snap["txs"][l1_tx1]
    del ch_snap["txs"][l2_tx1]
    r_seed = v.verify_log_checkpoint(l0_cp3, l0_tx3, _clean_ch(ch_snap), journal=j)
    assert r_seed.verdict == "ADMIT" and l0 in j.log_heads

    log_ctx_warm = {**log_ctx_full_cold, "predecessor_chain": [{"checkpoint": l1_cp1, "checkpoint_txid": l1_tx1}]}
    res_warm_bug = v.verify_credential(cred_env, None, cview, journal=j, log_ctx=log_ctx_warm)
    assert res_warm_bug.verdict == "REFUSE" and res_warm_bug.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Expected warm-journal SRI bug CHAIN_FRAME_INVALID, got {res_warm_bug}"
    )

    # POSITIVE BUG #2 (Terminal TEA Handover): Pin terminal TEA at L0_term with canonical 1-hop predecessor_chain=[L1_term]!
    tea_l0_term = {
        "checkpoint_state_id": l0_sid3,
        "checkpoint_txid": l0_tx3,
        "checkpoints_root": l0_cp3["payload"]["checkpoints_root"],
        "denials_root": dr_reinst2,
        "genesis_seal_outpoint": l0_gen_op,
        "handover_next_policy": seal_k["owner_pol"],
        "handover_next_vout": 1,
        "issuer_name": "id/uni",
        "issuer_registration": iss_reg,
        "log_id": l0,
        "log_root_height": 749001,
        "root_log_id": l0,
        "seq": 3,
        "terminal": True,
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/TrustedEpochAnchor", tea_l0_term) is None
    res_tea_bug = v.verify_credential(cred_env, None, cview, log_ctx=log_ctx_warm, trusted_epoch_anchor=tea_l0_term)
    assert res_tea_bug.verdict == "REFUSE" and res_tea_bug.refusal_code == "CHAIN_FRAME_INVALID", (
        f"Expected terminal-TEA SRI bug CHAIN_FRAME_INVALID, got {res_tea_bug}"
    )

    print("PASS P2-S4-01 (Class I HIGH — NEW CODE BUG): _verify_state_record_inclusion_height (L10982-11039) "
          "leaks child predecessor_chain=[L1_term] into verify_log_checkpoint(cp_L0_3), falsely refusing "
          "CHAIN_FRAME_INVALID on 100% honest cross-handover StateRecordInclusion under BOTH warm FencedJournal "
          "AND terminal TrustedEpochAnchor, while full cold 2-hop control ADMITS cleanly.")


if __name__ == "__main__":
    main()

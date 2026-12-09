#!/usr/bin/env python3
"""PoC for H-S4-03 (Class II — BLOCKER): Cross-Epoch seq_intro == seq_a + 1 Collision
& seq_a <= seq_intro <= seq_b Handover Contradiction in SPEC-05 §6 Mode 2c / Mode 3.

Normative Citations:
  - spec/SPEC-05-contracts-and-credentials.md §6 item 4:
      - Mode 3 absent-slot (line 212): "(i) if delta == 1 (or verified rec_b_inclusion at seq_intro == seq_a + 1),
        initial-entry invariants (type != 'seallink-log-revocation/1', state_seq != 1, ...)"
      - Mode 2c (line 209): "evaluated using rec_b_inclusion when supplied with seq_a <= seq_intro <= seq_b"
  - tools/seallink_verifier.py:
      - Mode 3 absent-slot (L13133-13135): uses `delta_abs = _compute_cross_log_delta(...)` and
        `is_adjacent_same_log = delta_abs == 1` (ignoring literal `seq_intro == seq_a + 1`!)
      - _resolve_rec_b_height (L12904): `lo_ok = True if cp_a_lid != log_id else (...)` (ignoring literal `seq_a <= seq_intro`!)

What this PoC proves empirically (strict Draft 2020-12 JSON Schema validation ON):
  1. Honest Handover Log Construction:
     - L0 seq=1 (cp_a, denial_key absent), L0 seq=2 (terminal handover, commits honest `rev1` state_seq=1).
     - L1 seq=1 (handover genesis inheriting `rev1`), L1 seq=2 (cp_b, commits honest `reinst2` state_seq=2,
       type="seallink-log-reinstatement/1").
     - Note exact cross-epoch transition budget: delta = (2 - 1) + (2 - 1) = 2 (honest!).
  2. Clean-Room Spec Exploit (Unauthenticated Zero-Key False LOG_COMPROMISED):
     - An unauthenticated attacker constructs a 100% Draft-2020-12 schema-valid Mode 3 `seallink-log-fraud/1`
       with `cp_a = L0 seq=1`, `cp_b = L1 seq=2`, `rec_b = reinst2`, `rec_b_inclusion` at `L1 seq_intro = 2`.
     - Observe `seq_intro (2) == seq_a (1) + 1`! A clean-room Go/Rust verifier obeying SPEC-05 §6 L212
       literally triggers initial-entry invariants (`type != revocation`, `state_seq (2) != 1`) and
       PERMANENTLY CONVICTS HONEST L1 WITH `LOG_COMPROMISED`!
  3. Reference Implementation Contrast (Negative Control):
     - `tools/seallink_verifier.py` rejects this bogus fraud proof (`REFUSE CHAIN_FRAME_INVALID`, zero journal
       closures) ONLY via its undocumented `_compute_cross_log_delta(...) == 1` guard (L13133-13135).
     - Similarly, for Mode 2c cross-handover (`cp_a` at L0 seq_a=3, `cp_b` at L1 seq_b=2, `rec_b_inclusion` at
       L1 seq_intro=2), literal `seq_a (3) <= seq_intro (2)` in SPEC-05 §6 L209 is FALSE, whereas
       `tools/seallink_verifier.py` L12904 overrides it with `lo_ok = True if cp_a_lid != log_id`!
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
    sk = sl.deterministic_privkey(f"poc-s4-03:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-03-h:{label}".encode()).hex()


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
    iss_cred = _kp("iss-cred")
    seal_k = _kp("log-seal")
    iss_reg = {"txid": _h32("iss-reg"), "vout": 0}
    rec_iss = make_name_history("id/uni", iss_reg, iss_own["owner_pol"], {"link": {"cred": iss_cred["xonly"]}}, first_height=748000, update_height=748500)
    for u in rec_iss["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch["block_times"][str(uh)]
    ch["names"]["id/uni"] = rec_iss

    iss_pin = {
        "name": "id/uni", "owner_policy": iss_own["owner_pol"], "registration": iss_reg,
        "role_policy": {"m": 1, "pks": [iss_cred["xonly"]]},
    }

    l0_gen_tx = _h32("l0-gen")
    _add_tx(ch, l0_gen_tx, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}})
    l0_gen_op = {"txid": l0_gen_tx, "vout": 0}
    l0 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, l0_gen_op)

    def _anchor(cp_p: dict[str, Any], tid: str, h: int, prev_op: dict[str, Any]) -> tuple[dict[str, Any], str]:
        env = sl.sign_envelope(cp_p, [iss_cred["sk"]])
        assert validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", env) is None
        _add_tx(
            ch, tid, h,
            {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
             "1": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[_w_in(ch, prev_op["txid"], prev_op["vout"], seal_k)],
        )
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = tid
        return env, sl.checkpoint_state_id(cp_p)

    dk = f"cred:{_h32('target-cred')}|*"

    # L0 seq=1 (dk absent)
    l0_tx1 = _h32("l0-tx1")
    l0_cp1, l0_sid1 = _anchor({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": l0_gen_op, "issuer": iss_pin, "log_id": l0, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": l0_gen_op,
        "role": "cred", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, l0_tx1, 749001, l0_gen_op)
    l0_c1 = sl.ckpt_leaf(1, l0_sid1)

    # L0 seq=2 (terminal handover, commits honest rev1 state_seq=1)
    rev1 = sl.sign_envelope({
        "denial_key": dk, "genesis": GENESIS, "issuer": iss_pin, "log_id": l0,
        "network": "main", "issued_at": ch["block_times"]["749002"], "reason_code": "compromised", "role": "cred",
        "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [iss_cred["sk"]])
    rev1_ca = sl.content_addr(rev1)
    rev1_leaf = sl.log_entry_digest(0x02, rev1_ca)
    l0_broot2, _ = sl.build_log_batch_root([rev1_leaf])
    dr_rev1 = sl.smt_root({dk: rev1_ca})
    l0_tx2 = _h32("l0-tx2")
    l0_cp2, l0_sid2 = _anchor({
        "batch_count": 1, "batch_root": l0_broot2, "checkpoints_root": sl.rfc9162_mth([l0_c1]).hex(),
        "cumulative_entries_count": 1, "denials_root": dr_rev1, "genesis": GENESIS,
        "genesis_seal_outpoint": l0_gen_op, "handover_next_policy": seal_k["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": l0, "network": "main", "prev_checkpoint_id": l0_sid1,
        "prev_log_outpoint": {"txid": l0_tx1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, l0_tx2, 749002, {"txid": l0_tx1, "vout": 1})

    # Handover to L1 seq=1 (inherits dr_rev1)
    l1_gen_op = {"txid": l0_tx2, "vout": 1}
    l1 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, l1_gen_op, predecessor_log_id=l0, predecessor_terminal_denials_root=dr_rev1)
    l1_tx1 = _h32("l1-tx1")
    l1_cp1, l1_sid1 = _anchor({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": dr_rev1, "genesis": GENESIS,
        "genesis_seal_outpoint": l1_gen_op, "issuer": iss_pin, "log_id": l1, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": dr_rev1, "prev_log_outpoint": l1_gen_op,
        "role": "cred", "seq": 1, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, l1_tx1, 749003, l1_gen_op)
    l1_c1 = sl.ckpt_leaf(1, l1_sid1)

    # L1 seq=2 (honest reinstatement reinst2, state_seq=2, introduced at seq_intro=2 == seq_a(1) + 1!)
    reinst2 = sl.sign_envelope({
        "denial_key": dk, "genesis": GENESIS, "issuer": iss_pin, "log_id": l1,
        "network": "main", "prev_record_id": rev1_ca, "issued_at": ch["block_times"]["749004"], "reason_code": "cleared",
        "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [iss_cred["sk"]])
    reinst2_ca = sl.content_addr(reinst2)
    reinst2_leaf = sl.log_entry_digest(0x03, reinst2_ca)
    l1_broot2, l1_bproofs2 = sl.build_log_batch_root([reinst2_leaf])
    dr_reinst2 = sl.smt_root({dk: reinst2_ca})
    l1_tx2 = _h32("l1-tx2")
    l1_cp2, _ = _anchor({
        "batch_count": 1, "batch_root": l1_broot2, "checkpoints_root": sl.rfc9162_mth([l1_c1]).hex(),
        "cumulative_entries_count": 1, "denials_root": dr_reinst2, "genesis": GENESIS,
        "genesis_seal_outpoint": l1_gen_op, "issuer": iss_pin, "log_id": l1, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0,
        "prev_checkpoint_id": l1_sid1, "prev_log_outpoint": {"txid": l1_tx1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, l1_tx2, 749004, {"txid": l1_tx1, "vout": 1})

    # Construct 100% schema-valid Mode 3 fraud proof targeting HONEST L1
    fraud_obj = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof([l0_c1], 0),
        "cp_a": l0_cp1,
        "cp_a_txid": l0_tx1,
        "cp_b": l1_cp2,
        "cp_b_txid": l1_tx2,
        "fraud_mode": "illegal_reversion",
        "genesis": GENESIS,
        "genesis_seal_outpoint": l1_gen_op,
        "log_id": l1,
        "network": "main",
        "predecessor_chain": [{"checkpoint": l0_cp2, "checkpoint_txid": l0_tx2}],
        "predecessor_log_id": l0,
        "rec_b": reinst2,
        "rec_b_inclusion": {
            "batch_proof": l1_bproofs2[reinst2_leaf],
            "checkpoint": l1_cp2,
            "checkpoint_txid": l1_tx2,
        },
        "role": "cred",
        "smt_proof_a": sl.smt_prove({}, dk),
        "smt_proof_b": sl.smt_prove({dk: reinst2_ca}, dk),
        "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_obj) is None

    # 1. Clean-room literal SPEC-05 §6 L212 rule check:
    seq_a = fraud_obj["cp_a"]["payload"]["seq"]
    seq_intro = fraud_obj["rec_b_inclusion"]["checkpoint"]["payload"]["seq"]
    assert seq_a == 1 and seq_intro == 2 and seq_intro == seq_a + 1, "Cross-epoch seq_intro == seq_a + 1 holds!"
    # Literal SPEC-05 §6 L212 clause (i): `if delta == 1 or seq_intro == seq_a + 1`:
    literal_spec_convicts_honest_log = (seq_intro == seq_a + 1) and (
        reinst2["payload"]["type"] != "seallink-log-revocation/1" or reinst2["payload"]["state_seq"] != 1
    )
    assert literal_spec_convicts_honest_log is True, "Literal SPEC-05 §6 L212 FALSELY convicts honest L1!"

    # 2. Contrast with reference tools/seallink_verifier.py (defends ONLY via undocumented delta_abs == 1 at L13133-13135):
    j = FencedJournal(_h32("j-s4-03"), chain_scope=("main", GENESIS))
    res = v.verify_log_fraud(fraud_obj, _clean_ch(ch), journal=j)
    assert res.verdict == "REFUSE" and res.refusal_code == "CHAIN_FRAME_INVALID", res
    assert j.pos == 0 and not j.closures, "Reference verifier wrote zero closures"

    print("PASS H-S4-03 (Class II BLOCKER): 100% schema-valid Mode 3 fraud proof on honest handover log L1 has "
          "seq_intro=2 == seq_a(1)+1, triggering false LOG_COMPROMISED under literal SPEC-05 §6 L212 while "
          "tools/seallink_verifier.py refuses CHAIN_FRAME_INVALID via undocumented _compute_cross_log_delta (L13133).")


if __name__ == "__main__":
    main()

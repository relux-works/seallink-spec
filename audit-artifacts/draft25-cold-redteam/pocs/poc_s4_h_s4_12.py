#!/usr/bin/env python3
"""PoC for H-S4-12 (Class II — HIGH): `rec_b_raw_hex` Lawful-Record / Unchanged-Leaf Gap
& `schemas/log.schema.json` Mode 3 Handover (`not required cp_a`) + `smt_proof.state` Gaps.

Normative Citations & Code Locations:
  - schemas/log.schema.json#/$defs/LogFraudProof:
      - Mode 3 `not required cp_a` (L555-562): requires `cp_b.payload.seq == 1` WITHOUT forbidding
        `predecessor_log_id` on `fraud` or `cp_b.payload`!
      - Mode 2 (L486-504) & Mode 3 (L564-570): omit `smt_proof.state` <-> `rec_b`/`rec_b_raw_hex` conditionals.
  - spec/SPEC-05-contracts-and-credentials.md §6 item 4 (L209, L211-213, L217 vs L226):
      Lacks the explicit parse-then-reject-if-lawful rule for `rec_b_raw_hex` (contrast `cp_next_raw_hex` L226).
  - tools/seallink_verifier.py:
      - `_extract_rec_b` (L12780-12800): undocumented parse-then-return `"valid_record"` guard
      - Mode 3 genesis (L13053): undocumented `"predecessor_log_id" not in cp_b["payload"]` guard
      - Mode 3 included-slot (L13187): `rec_b_ca != rec_a_ca` guard applied post-`_extract_rec_b`
      - Mode 2 absent (L12989): undocumented `"rec_b" not in f_res and "rec_b_raw_hex" not in f_res` guard

What this PoC proves empirically (strict Draft 2020-12 JSON Schema validation ON):
  1. All 4 clean-room trap inputs PASS strict Draft 2020-12 `schemas/log.schema.json#/$defs/LogFraudProof`!
     - Trap 1: Lawful honest `rec_honest` smuggled via `rec_b_raw_hex` in Mode 3 genesis `seq==1`.
     - Trap 2: Unchanged leaf (`rec_a == rec_honest`) smuggled via `rec_b_raw_hex = canonical_JCS(rec_honest).hex()`
       in Mode 3 included-slot.
     - Trap 3: Handover `L1 seq==1` carrying inherited `L0` reinstatement (`state_seq=2`) submitted to Mode 3
       with `cp_a` OMITTED (`predecessor_log_id` present on BOTH `fraud` and `cp_b.payload`!).
     - Trap 4: Mode 2 `smt_proof.state == "absent"` WITH bogus `rec_b` simultaneously present.
  2. Reference `tools/seallink_verifier.py` rejects ALL 4 traps (`CHAIN_FRAME_INVALID`, zero journal closures)
     ONLY via undocumented code guards (L12793, L13053, L13187, L12989), whereas a clean-room verifier
     relying on Draft 2020-12 schema validation + literal SPEC-05 §6 prose falsely convicts honest logs!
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
    sk = sl.deterministic_privkey(f"poc-s4-12:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-12-h:{label}".encode()).hex()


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

    iss_own, iss_cred, seal_k = _kp("owner"), _kp("cred"), _kp("seal")
    iss_reg = {"txid": _h32("iss-reg"), "vout": 0}
    rec = make_name_history("id/uni", iss_reg, iss_own["owner_pol"], {"link": {"cred": iss_cred["xonly"]}}, first_height=748000, update_height=748500)
    for u in rec["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch["block_times"][str(uh)]
    ch["names"]["id/uni"] = rec
    iss_pin = {"name": "id/uni", "owner_policy": iss_own["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [iss_cred["xonly"]]}}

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

    gen_tx = _h32("l0-gen")
    _add_tx(ch, gen_tx, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}})
    gen_op = {"txid": gen_tx, "vout": 0}
    l0 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, gen_op)
    dk = f"cred:{_h32('cred-1')}|*"

    # Honest L0 seq=1 with lawful rev1 (state_seq=1)
    rev1 = sl.sign_envelope({
        "denial_key": dk, "genesis": GENESIS, "issued_at": ch["block_times"]["749001"],
        "issuer": iss_pin, "log_id": l0, "network": "main", "reason_code": "audit",
        "role": "cred", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [iss_cred["sk"]])
    rev1_ca = sl.content_addr(rev1)
    rev1_leaf = sl.log_entry_digest(0x02, rev1_ca)
    broot_1, bproofs_1 = sl.build_log_batch_root([rev1_leaf])
    dr_1 = sl.smt_root({dk: rev1_ca})
    tx1 = _h32("l0-tx1")
    cp1, sid1 = _anchor({
        "batch_count": 1, "batch_root": broot_1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": dr_1, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": l0, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gen_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, tx1, 749001, gen_op)

    # Honest L0 seq=2 (unchanged leaf rev1!)
    tx2 = _h32("l0-tx2")
    cp2, sid2 = _anchor({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid1)]).hex(),
        "cumulative_entries_count": 1, "denials_root": dr_1, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "issuer": iss_pin, "log_id": l0, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_checkpoint_id": sid1,
        "prev_log_outpoint": {"txid": tx1, "vout": 1}, "role": "cred", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, tx2, 749002, {"txid": tx1, "vout": 1})

    # Honest L0 seq=3 (terminal handover with reinstatement state_seq=2) -> L1 seq=1 inheriting reinst2
    reinst2 = sl.sign_envelope({
        "denial_key": dk, "genesis": GENESIS, "issued_at": ch["block_times"]["749003"],
        "issuer": iss_pin, "log_id": l0, "network": "main", "prev_record_id": rev1_ca,
        "reason_code": "cleared", "role": "cred", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }, [iss_cred["sk"]])
    reinst2_ca = sl.content_addr(reinst2)
    broot_3, _ = sl.build_log_batch_root([sl.log_entry_digest(0x03, reinst2_ca)])
    dr_3 = sl.smt_root({dk: reinst2_ca})
    tx3 = _h32("l0-tx3")
    cp3, _ = _anchor({
        "batch_count": 1, "batch_root": broot_3, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid1), sl.ckpt_leaf(2, sid2)]).hex(),
        "cumulative_entries_count": 2, "denials_root": dr_3, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op, "handover_next_policy": seal_k["owner_pol"], "handover_next_vout": 1,
        "issuer": iss_pin, "log_id": l0, "network": "main", "prev_checkpoint_id": sid2,
        "prev_log_outpoint": {"txid": tx2, "vout": 1}, "role": "cred", "seq": 3, "terminal": True,
        "type": "seallink-log-checkpoint/1",
    }, tx3, 749003, {"txid": tx2, "vout": 1})

    l1_gen_op = {"txid": tx3, "vout": 1}
    l1 = sl.compute_log_id("main", GENESIS, "cred", "id/uni", iss_reg, l1_gen_op, predecessor_log_id=l0, predecessor_terminal_denials_root=dr_3)
    tx_l1_1 = _h32("l1-tx1")
    cp_l1_1, _ = _anchor({
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": dr_3, "genesis": GENESIS,
        "genesis_seal_outpoint": l1_gen_op, "issuer": iss_pin, "log_id": l1, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": dr_3, "prev_log_outpoint": l1_gen_op,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, tx_l1_1, 749004, l1_gen_op)

    cview = _clean_ch(ch)
    j = FencedJournal(_h32("j-s4-12"), chain_scope=("main", GENESIS))

    # Trap 1: Lawful rev1 smuggled via rec_b_raw_hex in Mode 3 genesis seq==1
    trap1 = {
        "cp_b": cp1, "cp_b_txid": tx1, "fraud_mode": "illegal_reversion",
        "genesis": GENESIS, "genesis_seal_outpoint": gen_op, "log_id": l0, "network": "main",
        "rec_b_raw_hex": sl.jcs_encode(rev1).hex(), "role": "cred",
        "smt_proof_b": sl.smt_prove({dk: rev1_ca}, dk), "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", trap1) is None
    r1 = v.verify_log_fraud(trap1, cview, journal=j)
    assert r1.verdict == "REFUSE" and r1.refusal_code == "CHAIN_FRAME_INVALID", r1

    # Trap 2: Unchanged leaf (cp1 -> cp2) smuggled via rec_b_raw_hex
    trap2 = {
        "cp_a": cp1, "cp_a_txid": tx1, "cp_b": cp2, "cp_b_txid": tx2, "fraud_mode": "illegal_reversion",
        "genesis": GENESIS, "genesis_seal_outpoint": gen_op, "log_id": l0, "network": "main",
        "rec_a": rev1, "rec_b_raw_hex": sl.jcs_encode(rev1).hex(), "role": "cred",
        "smt_proof_a": sl.smt_prove({dk: rev1_ca}, dk), "smt_proof_b": sl.smt_prove({dk: rev1_ca}, dk),
        "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", trap2) is None
    r2 = v.verify_log_fraud(trap2, cview, journal=j)
    assert r2.verdict == "REFUSE" and r2.refusal_code == "CHAIN_FRAME_INVALID", r2

    # Trap 3: Handover L1 seq==1 (predecessor_log_id present on BOTH fraud and cp_b.payload!) submitted to Mode 3
    # with cp_a OMITTED (warm/TEA handover omits predecessor_chain) -> PASSES Draft 2020-12 schema!
    tea_l0_term = {
        "checkpoint_state_id": sl.checkpoint_state_id(cp3["payload"]),
        "checkpoint_txid": tx3, "checkpoints_root": cp3["payload"]["checkpoints_root"],
        "denials_root": dr_3, "genesis_seal_outpoint": gen_op,
        "handover_next_policy": seal_k["owner_pol"], "handover_next_vout": 1,
        "issuer_name": "id/uni", "issuer_registration": iss_reg, "log_id": l0,
        "log_root_height": 749001, "root_log_id": l0, "seq": 3, "terminal": True,
    }
    trap3 = {
        "cp_b": cp_l1_1, "cp_b_txid": tx_l1_1, "fraud_mode": "illegal_reversion",
        "genesis": GENESIS, "genesis_seal_outpoint": l1_gen_op, "log_id": l1, "network": "main",
        "predecessor_log_id": l0,
        "rec_b": reinst2, "role": "cred", "smt_proof_b": sl.smt_prove({dk: reinst2_ca}, dk),
        "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", trap3) is None, "Schema gap: handover L1 seq==1 passes not-required cp_a!"
    r3 = v.verify_log_fraud(trap3, cview, journal=j, trusted_epoch_anchor=tea_l0_term)
    assert r3.verdict == "REFUSE" and r3.refusal_code == "CHAIN_FRAME_INVALID", r3

    # Trap 4: Mode 2 with smt_proof.state=="absent" AND rec_b present passes Draft 2020-12 schema!
    trap4 = {
        "batch_proof": bproofs_1[rev1_leaf], "cp_a": cp1, "cp_a_txid": tx1, "cp_b": cp1, "cp_b_txid": tx1,
        "fraud_mode": "revocation_omission", "genesis": GENESIS, "genesis_seal_outpoint": gen_op,
        "log_id": l0, "network": "main", "rec_b": rev1, "revocation": rev1, "role": "cred",
        "smt_proof": sl.smt_prove({}, dk), "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", trap4) is None, "Schema gap: absent + rec_b passes!"
    r4 = v.verify_log_fraud(trap4, cview, journal=j)
    assert r4.verdict == "REFUSE" and r4.refusal_code == "CHAIN_FRAME_INVALID", r4
    assert j.pos == 0 and not j.closures

    print("PASS H-S4-12 (Class II HIGH): All 4 traps (lawful rec_b_raw_hex, unchanged rec_b_raw_hex, handover "
          "L1 seq==1 with cp_a omitted, Mode 2 absent+rec_b) PASS strict Draft 2020-12 LogFraudProof schema, "
          "while tools/seallink_verifier.py refuses all 4 ONLY via undocumented code guards (L12793, L13053, L13187, L12989).")


if __name__ == "__main__":
    main()

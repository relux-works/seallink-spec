#!/usr/bin/env python3
"""PoC for H-S4-06 (Class II — HIGH): Missing 0x0b(role='log_seal') Freeze & Lineage
log_root_height Propagation in SPEC-05 §6 Mode 2, Mode 3, & Mode 4 Genesis.

Normative Citations:
  - spec/SPEC-05-contracts-and-credentials.md §6 item 4:
      - Mode 2 (L209), Mode 3 (L210-218), Mode 4 genesis seq==1 (L220): OMIT 0x0b(role="log_seal")
        freeze cutoff AND OMIT lineage L0 `log_root_height` propagation across predecessor_chain!
      - Contrast Mode 4 continuation (L221, L224, L225): explicitly mandates BOTH.
  - tools/seallink_verifier.py:
      - verify_log_fraud._auth_cp (L12731-12770): DOES apply 0x0b(role="log_seal") freeze cutoff AND
        propagates `fraud_log_root_h` (L0 h_cp1) across Mode 2, Mode 3, and Mode 4 genesis!

What this PoC proves empirically (strict Draft 2020-12 JSON Schema validation ON):
  1. Scenario A (Post-Freeze Retroactive Destruction of Honest Pre-h_c Log):
     - Honest L0 confirms cp_1 (h=749001) and cp_2 (h=749002).
     - At h=749005, owner freezes compromised log_seal with 0x0b(role="log_seal", h_c=749005).
     - At h=749006 (>= h_c!), attacker holding stolen log_seal + link.cred anchors cp_3 committing
       trivial Mode 3 fraud (invalid state_seq=99 revocation).
     - The Mode 3 `seallink-log-fraud/1` passes strict Draft 2020-12 schema validation and satisfies
       EVERY rule stated in SPEC-05 §6 L210-218 (so a clean-room verifier following L210-218 literally
       permanently nukes honest pre-749005 L0 with LOG_COMPROMISED!).
     - Reference `tools/seallink_verifier.py` defends ONLY via undocumented `_auth_cp` L12759-12770,
       refusing `CRED_ISSUER_CLOSED` with zero `LOG_COMPROMISED` closures!
  2. Scenario B (Post-Custody-Break L1 Lineage `log_root_height` Fraud Immunity Split):
     - Root L0 starts at h_cp1(L0)=749001, terminates at h=749002. Custody break occurs at h_seg=749004.
     - L0 hands over to L1 at h_cp1(L1)=749005 (>= h_seg!). Thief confirms post-break 0x0b(log_seal, h_c=749004)
       at h=749006. Dishonest L1 commits Mode 3 fraud at h=749007.
     - A clean-room verifier checking 0x0b(log_seal) on Mode 3 WITHOUT propagating L0's `log_root_height=749001`
       sees local `h_cp1(L1)=749005 >= h_seg=749004` and falsely refuses `CRED_ISSUER_CLOSED` (fraud immunity!),
       whereas `tools/seallink_verifier.py` propagates `fraud_log_root_h=749001 < 749004` (L12578, L12731)
       and convicts dishonest L1 with `LOG_COMPROMISED`!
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
    sk = sl.deterministic_privkey(f"poc-s4-06:{seed}")
    pk33 = sl.compressed_pubkey(sk)
    return {
        "sk": sk, "pk33": pk33, "xonly": sl.xonly_pubkey(sk),
        "p2wpkh_spk": sl.compile_script_policy({"kind": "key", "pk": pk33})[0].hex(),
        "owner_pol": {"kind": "key", "pk": pk33},
    }


def _h32(label: str) -> str:
    return sl.sha256(f"poc-s4-06-h:{label}".encode()).hex()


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


def _make_0x0b_log_seal_hex(name: str, reg: dict[str, Any], prev_upd_txid: str, h_c: int) -> str:
    brk = {
        "genesis": GENESIS,
        "h_c": h_c,
        "issuer": {"name": name, "registration": reg},
        "name_input": {"txid": prev_upd_txid, "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    return sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()


def main() -> None:
    assert jsonschema_available(), "jsonschema Draft 2020-12 MUST be enabled"
    v = Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS, enforce_schemas=True, require_jsonschema=True)

    # --- Scenario A: Post-freeze Mode 3 fraud at h_b >= h_c ---
    ch_a = _make_chain()
    iss_own = _kp("a-owner")
    iss_cred = _kp("a-cred")
    seal_k = _kp("a-seal")
    iss_reg = {"txid": _h32("a-reg"), "vout": 0}
    rec_a0 = make_name_history("id/uni-a", iss_reg, iss_own["owner_pol"], {"link": {"cred": iss_cred["xonly"]}}, first_height=748000, update_height=748500)
    prev_u_txid = rec_a0["updates"][-1]["txid"]
    op0b_a = _make_0x0b_log_seal_hex("id/uni-a", iss_reg, prev_u_txid, h_c=749005)
    rec_a = make_name_history(
        "id/uni-a", iss_reg, iss_own["owner_pol"], {"link": {"cred": iss_cred["xonly"]}},
        first_height=748000, update_height=748500,
        extra_updates=[{"txid": _h32("a-freeze-0x0b"), "confirmed_height": 749005, "value": {"link": {"cred": iss_cred["xonly"]}}, "opreturn_hex": op0b_a}],
    )
    for u in rec_a["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch_a["block_times"][str(uh)]
    ch_a["names"]["id/uni-a"] = rec_a
    iss_pin_a = {"name": "id/uni-a", "owner_policy": iss_own["owner_pol"], "registration": iss_reg, "role_policy": {"m": 1, "pks": [iss_cred["xonly"]]}}

    gen_tx_a = _h32("a-gen")
    _add_tx(ch_a, gen_tx_a, 749000, {"0": {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 1000}})
    gen_op_a = {"txid": gen_tx_a, "vout": 0}
    l0_a = sl.compute_log_id("main", GENESIS, "cred", "id/uni-a", iss_reg, gen_op_a)

    def _anchor(ch: dict[str, Any], cp_p: dict[str, Any], signer_k: dict[str, Any], sk_seal: dict[str, Any], tid: str, h: int, prev_op: dict[str, Any]) -> tuple[dict[str, Any], str]:
        env = sl.sign_envelope(cp_p, [signer_k["sk"]])
        assert validate_against_schema("schemas/log.schema.json#/$defs/LogCheckpoint", env) is None
        _add_tx(
            ch, tid, h,
            {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "value_sat": 0},
             "1": {"script_pubkey_hex": sk_seal["p2wpkh_spk"], "value_sat": 1000}},
            inputs=[_w_in(ch, prev_op["txid"], prev_op["vout"], sk_seal)],
        )
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = tid
        return env, sl.checkpoint_state_id(cp_p)

    # cp1 (h=749001 < h_c=749005, honest)
    tx_a1 = _h32("a-tx1")
    cp_a1, sid_a1 = _anchor(ch_a, {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_a, "issuer": iss_pin_a, "log_id": l0_a, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_log_outpoint": gen_op_a,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, iss_cred, seal_k, tx_a1, 749001, gen_op_a)

    # cp2 (h=749006 >= h_c=749005, post-freeze attacker commits state_seq=99 Mode 3 fraud!)
    dk_a = f"cred:{_h32('cred-a')}|*"
    bad_rev_a = sl.sign_envelope({
        "denial_key": dk_a, "genesis": GENESIS, "issued_at": ch_a["block_times"]["749006"],
        "issuer": iss_pin_a, "log_id": l0_a, "network": "main", "prev_record_id": _h32("fake-prev"),
        "reason_code": "evil", "role": "cred", "state_seq": 99, "type": "seallink-log-revocation/1",
    }, [iss_cred["sk"]])
    bad_rev_a_ca = sl.content_addr(bad_rev_a)
    tx_a2 = _h32("a-tx2")
    cp_a2, _ = _anchor(ch_a, {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid_a1)]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.smt_root({dk_a: bad_rev_a_ca}), "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_a, "issuer": iss_pin_a, "log_id": l0_a, "network": "main",
        "next_log_policy": seal_k["owner_pol"], "next_log_vout": 1, "prev_checkpoint_id": sid_a1,
        "prev_log_outpoint": {"txid": tx_a1, "vout": 1}, "role": "cred", "seq": 2, "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }, iss_cred, seal_k, tx_a2, 749006, {"txid": tx_a1, "vout": 1})

    fraud_a = {
        "cp_a": cp_a1, "cp_a_txid": tx_a1, "cp_b": cp_a2, "cp_b_txid": tx_a2,
        "fraud_mode": "illegal_reversion", "genesis": GENESIS, "genesis_seal_outpoint": gen_op_a,
        "log_id": l0_a, "network": "main", "rec_b": bad_rev_a, "role": "cred",
        "smt_proof_a": sl.smt_prove({}, dk_a), "smt_proof_b": sl.smt_prove({dk_a: bad_rev_a_ca}, dk_a),
        "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_a) is None

    # Reference verifier defends Scenario A via undocumented _auth_cp 0x0b(log_seal) check (L12759-12770):
    j_a = FencedJournal(_h32("j-s4-06a"), chain_scope=("main", GENESIS))
    res_a = v.verify_log_fraud(fraud_a, _clean_ch(ch_a), journal=j_a)
    assert res_a.verdict == "REFUSE" and res_a.refusal_code == "CRED_ISSUER_CLOSED", res_a
    assert not j_a.closures, "Honest pre-freeze L0 must NOT get LOG_COMPROMISED!"

    # Negative control: Without the 0x0b(log_seal) freeze, the EXACT SAME fraud_a DOES convict LOG_COMPROMISED!
    ch_a_nofreeze = copy.deepcopy(ch_a)
    ch_a_nofreeze["names"]["id/uni-a"]["updates"].pop()
    res_a_nofreeze = v.verify_log_fraud(fraud_a, _clean_ch(ch_a_nofreeze))
    assert res_a_nofreeze.verdict == "ADMIT" and res_a_nofreeze.details["closure_cause"] == "LOG_COMPROMISED", res_a_nofreeze

    # --- Scenario B: Post-custody-break L1 Mode 3 fraud with lineage L0 log_root_height=749001 < h_seg=749004 ---
    ch_b = _make_chain()
    own_b1, own_b_thief = _kp("b-owner1"), _kp("b-thief")
    cred_b, seal_b = _kp("b-cred"), _kp("b-seal")
    reg_b = {"txid": _h32("b-reg"), "vout": 0}
    rec_b0 = make_name_history("id/uni-b", reg_b, own_b1["owner_pol"], {"link": {"cred": cred_b["xonly"]}}, first_height=748000, update_height=748500)
    # Custody break at h_seg=749004 (non-SIGHASH_ALL transfer own_b1 -> own_b_thief -> custody_broken=True),
    # followed by clean owner-authored SIGHASH_ALL self-update under own_b_thief at h=749005, then 0x0b at h=749006!
    brk_txid = _h32("b-custody-break")
    thief_self_txid = _h32("b-thief-self")
    op0b_thief = _make_0x0b_log_seal_hex("id/uni-b", reg_b, thief_self_txid, h_c=749004)
    rec_b = make_name_history(
        "id/uni-b", reg_b, own_b1["owner_pol"], {"link": {"cred": cred_b["xonly"]}},
        first_height=748000, update_height=748500,
        extra_updates=[
            {
                "txid": brk_txid, "confirmed_height": 749004,
                "value": {},
                "owner_policy": own_b_thief["owner_pol"],
                "witness_policy": own_b1["owner_pol"],
                "sighash_bytes": [0x81],
            },
            {
                "txid": thief_self_txid, "confirmed_height": 749005,
                "value": {"link": {"cred": cred_b["xonly"]}},
                "owner_policy": own_b_thief["owner_pol"],
                "witness_policy": own_b_thief["owner_pol"],
                "sighash_bytes": [0x01],
            },
            {
                "txid": _h32("b-thief-0x0b"), "confirmed_height": 749006,
                "value": {"link": {"cred": cred_b["xonly"]}},
                "owner_policy": own_b_thief["owner_pol"],
                "witness_policy": own_b_thief["owner_pol"],
                "opreturn_hex": op0b_thief,
            },
        ],
    )
    for u in rec_b["updates"]:
        uh = u["confirmed_height"]
        u["block_hash"] = _bh(uh)
        u["block_time"] = ch_b["block_times"][str(uh)]
    ch_b["names"]["id/uni-b"] = rec_b

    pin_b_old = {"name": "id/uni-b", "owner_policy": own_b1["owner_pol"], "registration": reg_b, "role_policy": {"m": 1, "pks": [cred_b["xonly"]]}}
    pin_b_new = {"name": "id/uni-b", "owner_policy": own_b_thief["owner_pol"], "registration": reg_b, "role_policy": {"m": 1, "pks": [cred_b["xonly"]]}}

    gen_tx_b = _h32("b-gen")
    _add_tx(ch_b, gen_tx_b, 749000, {"0": {"script_pubkey_hex": seal_b["p2wpkh_spk"], "value_sat": 1000}})
    gen_op_b0 = {"txid": gen_tx_b, "vout": 0}
    l0_b = sl.compute_log_id("main", GENESIS, "cred", "id/uni-b", reg_b, gen_op_b0)
    tx_b0_1 = _h32("b-l0-tx1")
    cp_b0_1, _ = _anchor(ch_b, {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_b0, "handover_next_policy": seal_b["owner_pol"], "handover_next_vout": 1,
        "issuer": pin_b_old, "log_id": l0_b, "network": "main", "prev_log_outpoint": gen_op_b0,
        "role": "cred", "seq": 1, "terminal": True, "type": "seallink-log-checkpoint/1",
    }, cred_b, seal_b, tx_b0_1, 749001, gen_op_b0)

    # Handover L0 -> L1 at h=749005 (>= h_seg=749004!)
    gen_op_b1 = {"txid": tx_b0_1, "vout": 1}
    l1_b = sl.compute_log_id("main", GENESIS, "cred", "id/uni-b", reg_b, gen_op_b1, predecessor_log_id=l0_b, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
    tx_b1_1 = _h32("b-l1-tx1")
    cp_b1_1, sid_b1_1 = _anchor(ch_b, {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_b1, "issuer": pin_b_new, "log_id": l1_b, "network": "main",
        "next_log_policy": seal_b["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0_b,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": gen_op_b1,
        "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, cred_b, seal_b, tx_b1_1, 749005, gen_op_b1)

    dk_b = f"cred:{_h32('cred-b')}|*"
    bad_rev_b = sl.sign_envelope({
        "denial_key": dk_b, "genesis": GENESIS, "issued_at": ch_b["block_times"]["749007"],
        "issuer": pin_b_new, "log_id": l1_b, "network": "main", "prev_record_id": _h32("fake-prev-b"),
        "reason_code": "evil", "role": "cred", "state_seq": 50, "type": "seallink-log-revocation/1",
    }, [cred_b["sk"]])
    bad_rev_b_ca = sl.content_addr(bad_rev_b)
    tx_b1_2 = _h32("b-l1-tx2")
    cp_b1_2, _ = _anchor(ch_b, {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid_b1_1)]).hex(),
        "cumulative_entries_count": 0, "denials_root": sl.smt_root({dk_b: bad_rev_b_ca}), "genesis": GENESIS,
        "genesis_seal_outpoint": gen_op_b1, "issuer": pin_b_new, "log_id": l1_b, "network": "main",
        "next_log_policy": seal_b["owner_pol"], "next_log_vout": 1, "predecessor_log_id": l0_b,
        "prev_checkpoint_id": sid_b1_1, "prev_log_outpoint": {"txid": tx_b1_1, "vout": 1},
        "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }, cred_b, seal_b, tx_b1_2, 749007, {"txid": tx_b1_1, "vout": 1})

    fraud_b = {
        "cp_a": cp_b1_1, "cp_a_txid": tx_b1_1, "cp_b": cp_b1_2, "cp_b_txid": tx_b1_2,
        "fraud_mode": "illegal_reversion", "genesis": GENESIS, "genesis_seal_outpoint": gen_op_b1,
        "log_id": l1_b, "network": "main", "predecessor_chain": [{"checkpoint": cp_b0_1, "checkpoint_txid": tx_b0_1}],
        "predecessor_log_id": l0_b, "rec_b": bad_rev_b, "role": "cred",
        "smt_proof_a": sl.smt_prove({}, dk_b), "smt_proof_b": sl.smt_prove({dk_b: bad_rev_b_ca}, dk_b),
        "type": "seallink-log-fraud/1",
    }
    assert validate_against_schema("schemas/log.schema.json#/$defs/LogFraudProof", fraud_b) is None
    res_b = v.verify_log_fraud(fraud_b, _clean_ch(ch_b))
    assert res_b.verdict == "ADMIT" and res_b.details["closure_cause"] == "LOG_COMPROMISED", res_b

    print("PASS H-S4-06 (Class II HIGH): SPEC-05 §6 L209-220 omits 0x0b(log_seal) freeze & L0 log_root_height "
          "propagation in Mode 2/3/4-genesis (leaving clean-room impls vulnerable to post-freeze destruction or L1 "
          "fraud immunity), whereas tools/seallink_verifier.py defends both scenarios via _auth_cp L12731-12770.")


if __name__ == "__main__":
    main()

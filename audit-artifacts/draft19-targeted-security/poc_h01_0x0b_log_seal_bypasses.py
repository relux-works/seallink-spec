#!/usr/bin/env python3
"""PoC H-01 (HIGH): 0x0b(role="log_seal", log_id?) Freeze Bypasses, Post-Expiry Mode-4 Kill,
Missing-Spender Fail-Open, Stateful Backdate Deadlock, & ClosureSubject Schema Mismatch (D19-DEC-1D).

Proves all 6 verified defects (with positive and negative controls):
  (a) 0x0b(role="log_seal", log_id=L0) fails to freeze handover successor L1 (cold + warm split-brain);
  (b) Mode 4 cp_next_raw_hex with cp_prev=L0_term bypasses 0x0b(log_seal, log_id=L1) AND kills honest L0;
  (c) After issuer name expiry, _log_seal_freeze_for_issuer returns None -> stolen log_seal kills frozen log via Mode 4;
  (d) _check_vout1_liveness:9201 fails OPEN when spent_by_txid is missing from chain.txs (resurrects superseded pre-freeze cp1);
  (e) Backdated 0x0b(log_seal, h_c <= ex_head.confirmed_height) deadlocks stateful verifiers while cold admits cp1;
  (f) ClosureSubject schema forbids role="log_seal" and log_id (WIRE_MEMBER).

Refs:
  - tools/seallink_verifier.py:3400-3425, 8065-8119, 8214-8346, 8877-8879, 9052-9054, 9197-9202, 9929-9941
  - schemas/invocation.schema.json:463-476

Exit 0 iff reproduced (with positive and negative controls).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def _append_0x0b(chain_d: dict, iss_name: str, iss_reg: dict, iss_owner_pol: dict, h_upd: int, h_c: int, *, log_id: str | None = None) -> str:
    nh = chain_d["names"][iss_name]
    prev_u = nh["updates"][-1]
    u_tx = rm._h32(f"h01-0x0b-{iss_name}-{h_upd}-{h_c}-{log_id}")
    brk: dict = {
        "genesis": rm.GENESIS_MAIN,
        "h_c": h_c,
        "issuer": {"name": iss_name, "registration": iss_reg},
        "name_input": {"txid": prev_u["txid"], "vout": 0},
        "role": "log_seal",
        "type": "seallink-credential-break/1",
    }
    if log_id is not None:
        brk["log_id"] = log_id
    op0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=h_c).hex()
    nh["updates"].append({
        "confirmed_height": h_upd,
        "op": "NAME_UPDATE",
        "opreturn_hex": op0b,
        "output_script_hex": prev_u["output_script_hex"],
        "owner_policy": iss_owner_pol,
        "prev_input": {"sighash_bytes": [0x01], "txid": prev_u["txid"], "vout": 0, "witness_policy": iss_owner_pol},
        "txid": u_tx,
        "vout": 0,
    })
    chain_d["txs"][u_tx] = {"confirmed_height": h_upd, "opreturn_hex": op0b, "outputs": {}}
    return u_tx


def _build_l0_handover_l1(tag: str, h_l0: int = 749980, h_l1: int = 749990):
    eco = bd11._build_log_ecosystem(tag, role="notary", with_4_checkpoints=False)
    l0 = eco["log_id"]
    cp0_p = copy.deepcopy(eco["cp1_env"]["payload"])
    cp0_p["terminal"] = True
    cp0_p.pop("next_log_policy", None)
    cp0_p.pop("next_log_vout", None)
    cp0_p["handover_next_policy"] = eco["seal_pol"]
    cp0_p["handover_next_vout"] = 1
    cp0_env = sl.sign_envelope(cp0_p, [eco["iss_role"]["sk"]])
    cp0_ca = sl.content_addr(cp0_env)
    cp0_tx = eco["cp1_tx"]

    l1_gen_op = {"txid": cp0_tx, "vout": 1}
    l1 = sl.compute_log_id(
        "main", rm.GENESIS_MAIN, "notary", eco["iss_name"], eco["iss_reg"], l1_gen_op,
        predecessor_log_id=l0, predecessor_terminal_denials_root=cp0_p["denials_root"],
    )
    cp1_p = {
        "type": "seallink-log-checkpoint/1",
        "network": "main",
        "genesis": rm.GENESIS_MAIN,
        "role": "notary",
        "issuer": eco["iss_role_pin"],
        "log_id": l1,
        "genesis_seal_outpoint": l1_gen_op,
        "predecessor_log_id": l0,
        "predecessor_terminal_denials_root": cp0_p["denials_root"],
        "seq": 1,
        "prev_log_outpoint": l1_gen_op,
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "cumulative_entries_count": 0,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "denials_root": cp0_p["denials_root"],
        "terminal": False,
        "next_log_vout": 1,
        "next_log_policy": eco["seal_pol"],
    }
    cp1_env = sl.sign_envelope(cp1_p, [eco["iss_role"]["sk"]])
    cp1_ca = sl.content_addr(cp1_env)
    cp1_tx = rm._h32(f"{tag}-l1-cp1")

    ch = copy.deepcopy(eco["chain_at_cp1"])
    ch["txs"][cp0_tx]["confirmed_height"] = h_l0
    ch["txs"][cp0_tx]["opreturn_hex"] = sl.encode_opreturn(0x14, cp0_ca).hex()
    ch["txs"][cp0_tx]["outputs"]["1"]["spent_by_txid"] = cp1_tx
    ch["txs"][cp1_tx] = {
        "confirmed_height": h_l1,
        "inputs": [rm.make_policy_input(cp0_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, cp1_ca).hex(),
        "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(eco["seal_pol"])[0].hex()}},
    }
    return eco, l0, cp0_env, cp0_tx, l1, cp1_env, cp1_tx, ch


def main() -> int:
    v = sv.Tier1Verifier(require_jsonschema=True)

    # ------------------------------------------------------------------
    # (a) 0x0b(log_seal, log_id=L0) fails to freeze handover successor L1 (cold + warm split-brain)
    # ------------------------------------------------------------------
    eco, l0, cp0_env, cp0_tx, l1, cp1_env, cp1_tx, ch_base = _build_l0_handover_l1("poc-h01-a", h_l0=749980, h_l1=749990)
    iss_own_pol = eco["chain"]["names"][eco["iss_name"]]["updates"][-1]["owner_policy"]

    # Negative control: Unscoped 0x0b(role="log_seal", h_c=749985) DOES freeze L1 at h=749990!
    ch_unscoped = copy.deepcopy(ch_base)
    _append_0x0b(ch_unscoped, eco["iss_name"], eco["iss_reg"], iss_own_pol, h_upd=749986, h_c=749985, log_id=None)
    neg_a = v.verify_log_checkpoint(
        cp1_env, cp1_tx, sv.ChainView(rm.normalize_chain_fixture(ch_unscoped)),
        predecessor_chain=[{"checkpoint": cp0_env, "checkpoint_txid": cp0_tx}],
        expected_log_id=l0,
    )
    assert neg_a.verdict == "REFUSE" and neg_a.refusal_code == "CRED_ISSUER_CLOSED", neg_a
    print(f"[NEG-A] Unscoped 0x0b(log_seal, h_c=749985) blocks L1 at h=749990: {neg_a.refusal_code}")

    # Positive control A1 (Cold): Scoped 0x0b(log_seal, log_id=L0, h_c=749985) fails to block L1 at h=749990!
    ch_scoped_l0 = copy.deepcopy(ch_base)
    _append_0x0b(ch_scoped_l0, eco["iss_name"], eco["iss_reg"], iss_own_pol, h_upd=749986, h_c=749985, log_id=l0)
    pos_a1 = v.verify_log_checkpoint(
        cp1_env, cp1_tx, sv.ChainView(rm.normalize_chain_fixture(ch_scoped_l0)),
        predecessor_chain=[{"checkpoint": cp0_env, "checkpoint_txid": cp0_tx}],
        expected_log_id=l0,
    )
    assert pos_a1.verdict == "ADMIT", f"[POS-A1] Expected ADMIT bypass of log_id=L0 freeze on L1, got {pos_a1}"
    print(f"[POS-A1] Cold bypass: 0x0b(log_seal, log_id=L0, h_c=749985) ADMITTED successor L1 at h=749990: {pos_a1.verdict}")

    # Positive control A2 (Warm vs Cold split-brain with backdated h_c=749979 <= h(L0)=749980):
    # Warm verifier persisted L0 before 0x0b confirmed; then backdated 0x0b(log_seal, log_id=L0, h_c=749979) confirms!
    ch_before = copy.deepcopy(ch_base)
    ch_before["txs"].pop(cp1_tx, None)
    ch_before["txs"][cp0_tx]["outputs"]["1"].pop("spent_by_txid", None)
    j_warm = sv.FencedJournal(rm._h32("poc-h01-warm"), chain_scope=("main", rm.GENESIS_MAIN))
    r_pre = v.verify_log_checkpoint(cp0_env, cp0_tx, sv.ChainView(rm.normalize_chain_fixture(ch_before)), journal=j_warm)
    assert r_pre.verdict == "ADMIT", r_pre

    ch_back = copy.deepcopy(ch_base)
    _append_0x0b(ch_back, eco["iss_name"], eco["iss_reg"], iss_own_pol, h_upd=749986, h_c=749979, log_id=l0)
    ch_back_v = sv.ChainView(rm.normalize_chain_fixture(ch_back))
    r_cold_b = v.verify_log_checkpoint(cp1_env, cp1_tx, ch_back_v, predecessor_chain=[{"checkpoint": cp0_env, "checkpoint_txid": cp0_tx}], expected_log_id=l0)
    r_warm_b = v.verify_log_checkpoint(cp1_env, cp1_tx, ch_back_v, journal=j_warm, expected_log_id=l0)
    assert r_cold_b.verdict == "REFUSE" and r_cold_b.refusal_code == "CRED_ISSUER_CLOSED", r_cold_b
    assert r_warm_b.verdict == "ADMIT", r_warm_b
    print(f"[POS-A2] Cold vs Warm split-brain on backdated 0x0b(log_id=L0, h_c=749979): cold={r_cold_b.refusal_code}, warm={r_warm_b.verdict}")

    # ------------------------------------------------------------------
    # (b) Mode 4 cp_prev=L0_term bypasses 0x0b(log_seal, log_id=L1) AND kills honest finalized L0!
    # ------------------------------------------------------------------
    bad_raw = b"malformed-post-freeze-l1"
    bad_tx = rm._h32("poc-h01-bad-l1-tx")
    ch_b = copy.deepcopy(ch_base)
    _append_0x0b(ch_b, eco["iss_name"], eco["iss_reg"], iss_own_pol, h_upd=749992, h_c=749991, log_id=l1)
    ch_b["txs"][cp1_tx]["outputs"]["1"]["spent_by_txid"] = bad_tx
    ch_b["txs"][bad_tx] = {
        "confirmed_height": 749994,  # >= h_c(L1) = 749991
        "inputs": [rm.make_policy_input(cp1_tx, 1, eco["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(bad_raw).hex()).hex(),
        "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(eco["seal_pol"])[0].hex()}},
    }
    ch_b_v = sv.ChainView(rm.normalize_chain_fixture(ch_b))
    # Targeting L1 directly is properly blocked by 0x0b(log_seal, log_id=L1):
    f_l1 = {
        "type": "seallink-log-fraud/1", "network": "main", "genesis": rm.GENESIS_MAIN, "role": "notary",
        "log_id": l1, "genesis_seal_outpoint": {"txid": cp0_tx, "vout": 1}, "predecessor_log_id": l0,
        "predecessor_chain": [{"checkpoint": cp0_env, "checkpoint_txid": cp0_tx}],
        "fraud_mode": "invalid_checkpoint_chain", "cp_prev": cp1_env, "cp_prev_txid": cp1_tx,
        "cp_next_raw_hex": bad_raw.hex(), "cp_next_txid": bad_tx,
    }
    r_f_l1 = v.verify_log_fraud(f_l1, ch_b_v)
    assert r_f_l1.verdict == "REFUSE" and r_f_l1.refusal_code == "CRED_ISSUER_CLOSED", r_f_l1
    # Targeting honest finalized L0 with the EXACT SAME frozen L1 tx bypasses L1 freeze & kills L0!
    f_l0 = {
        "type": "seallink-log-fraud/1", "network": "main", "genesis": rm.GENESIS_MAIN, "role": "notary",
        "log_id": l0, "genesis_seal_outpoint": eco["gen_op"],
        "fraud_mode": "invalid_checkpoint_chain", "cp_prev": cp0_env, "cp_prev_txid": cp0_tx,
        "cp_next_raw_hex": bad_raw.hex(), "cp_next_txid": bad_tx,
    }
    r_f_l0 = v.verify_log_fraud(f_l0, ch_b_v)
    assert r_f_l0.verdict == "ADMIT", f"[POS-B] Expected Mode 4 to bypass L1 freeze & kill honest L0, got {r_f_l0}"
    print(f"[POS-B] Mode 4 cp_prev=L0_term bypassed 0x0b(log_id=L1) (L1={r_f_l1.refusal_code}) & KILLED honest L0 ({r_f_l0.verdict})")

    # ------------------------------------------------------------------
    # (c) Post-expiry issuer name causes _log_seal_freeze_for_issuer -> None -> Mode 4 destroys frozen log!
    # ------------------------------------------------------------------
    eco_c = bd11._build_log_ecosystem("poc-h01-c", role="notary", with_4_checkpoints=False)
    ch_c = copy.deepcopy(eco_c["chain_at_cp1"])
    iss_own_c = ch_c["names"][eco_c["iss_name"]]["updates"][-1]["owner_policy"]
    # Confirm unscoped 0x0b(log_seal, h_c=749990) at h=749991 -> name expires at 749991 + 36000 = 785991
    _append_0x0b(ch_c, eco_c["iss_name"], eco_c["iss_reg"], iss_own_c, h_upd=749991, h_c=749990, log_id=None)
    rm.sync_chain_tip(ch_c, height=790000)  # issuer name is now expired!
    bad_exp_tx = rm._h32("poc-h01-exp-bad")
    ch_c["txs"][eco_c["cp1_tx"]]["outputs"]["1"]["spent_by_txid"] = bad_exp_tx
    ch_c["txs"][bad_exp_tx] = {
        "confirmed_height": 789990,  # > expiry (785991) and >= h_c (749990)
        "inputs": [rm.make_policy_input(eco_c["cp1_tx"], 1, eco_c["seal_pol"])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(b"post-expiry-junk").hex()).hex(),
        "outputs": {"1": {"script_pubkey_hex": sl.compile_script_policy(eco_c["seal_pol"])[0].hex()}},
    }
    f_exp = {
        "type": "seallink-log-fraud/1", "network": "main", "genesis": rm.GENESIS_MAIN, "role": "notary",
        "log_id": eco_c["log_id"], "genesis_seal_outpoint": eco_c["gen_op"],
        "fraud_mode": "invalid_checkpoint_chain", "cp_prev": eco_c["cp1_env"], "cp_prev_txid": eco_c["cp1_tx"],
        "cp_next_raw_hex": b"post-expiry-junk".hex(), "cp_next_txid": bad_exp_tx,
    }
    r_exp = v.verify_log_fraud(f_exp, sv.ChainView(rm.normalize_chain_fixture(ch_c)))
    assert r_exp.verdict == "ADMIT", f"[POS-C] Expected post-expiry Mode 4 destruction of frozen log, got {r_exp}"
    print(f"[POS-C] Post-expiry name bypassed unscoped 0x0b(log_seal, h_c=749990) via Mode 4 -> {r_exp.verdict} (LOG_COMPROMISED)")

    # ------------------------------------------------------------------
    # (d) _check_vout1_liveness:9201 fails OPEN when spent_by_txid is missing from chain.txs
    # ------------------------------------------------------------------
    eco_d = bd11._build_log_ecosystem("poc-h01-d", role="notary", with_4_checkpoints=True)
    ch_d = copy.deepcopy(eco_d["chain_at_cp2"])
    iss_own_d = ch_d["names"][eco_d["iss_name"]]["updates"][-1]["owner_policy"]
    # cp1 at h=749985, cp2 at h=749987; owner freezes at h_c=749995 (> h(cp2)!)
    _append_0x0b(ch_d, eco_d["iss_name"], eco_d["iss_reg"], iss_own_d, h_upd=749996, h_c=749995, log_id=None)
    # Remove cp2_tx from chain.txs while keeping cp1.vout[1].spent_by_txid == cp2_tx!
    ch_d["txs"].pop(eco_d["cp2_tx"], None)
    r_d = v.verify_log_checkpoint(eco_d["cp1_env"], eco_d["cp1_tx"], sv.ChainView(rm.normalize_chain_fixture(ch_d)), is_head=True)
    assert r_d.verdict == "ADMIT", f"[POS-D] Expected superseded cp1 ADMIT when spender tx omitted, got {r_d}"
    print(f"[POS-D] _check_vout1_liveness failed OPEN under 0x0b(log_seal) with omitted spender tx -> superseded cp1 {r_d.verdict}")

    # ------------------------------------------------------------------
    # (e) Stateful vs Cold deadlock on backdated 0x0b(log_seal, h_c <= ex_head.confirmed_height)
    # ------------------------------------------------------------------
    eco_e = bd11._build_log_ecosystem("poc-h01-e", role="notary", with_4_checkpoints=True)
    ch_e0 = copy.deepcopy(eco_e["chain_at_cp2"])
    j_e = sv.FencedJournal(rm._h32("poc-h01-je"), chain_scope=("main", rm.GENESIS_MAIN))
    assert v.verify_log_checkpoint(eco_e["cp2_env"], eco_e["cp2_tx"], sv.ChainView(rm.normalize_chain_fixture(ch_e0)), journal=j_e).verdict == "ADMIT"
    # Owner discovers compromise and confirms backdated 0x0b(log_seal, h_c = h(cp2))
    h_cp2_e = int(ch_e0["txs"][eco_e["cp2_tx"]]["confirmed_height"])
    ch_e1 = copy.deepcopy(ch_e0)
    iss_own_e = ch_e1["names"][eco_e["iss_name"]]["updates"][-1]["owner_policy"]
    _append_0x0b(ch_e1, eco_e["iss_name"], eco_e["iss_reg"], iss_own_e, h_upd=h_cp2_e + 1, h_c=h_cp2_e, log_id=None)
    ch_e1_v = sv.ChainView(rm.normalize_chain_fixture(ch_e1))
    r_e_cold = v.verify_log_checkpoint(eco_e["cp1_env"], eco_e["cp1_tx"], ch_e1_v)
    r_e_warm_cp2 = v.verify_log_checkpoint(eco_e["cp2_env"], eco_e["cp2_tx"], ch_e1_v, journal=j_e)
    r_e_warm_cp1 = v.verify_log_checkpoint(eco_e["cp1_env"], eco_e["cp1_tx"], ch_e1_v, journal=j_e)
    assert r_e_cold.verdict == "ADMIT", r_e_cold
    assert r_e_warm_cp2.verdict == "REFUSE" and r_e_warm_cp2.refusal_code == "CRED_ISSUER_CLOSED", r_e_warm_cp2
    assert r_e_warm_cp1.verdict == "REFUSE" and r_e_warm_cp1.refusal_code == "CHAIN_FRAME_INVALID", r_e_warm_cp1
    print(f"[POS-E] Backdated 0x0b deadlock: cold(cp1)={r_e_cold.verdict}, warm(cp2)={r_e_warm_cp2.refusal_code}, warm(cp1)={r_e_warm_cp1.refusal_code}")

    # ------------------------------------------------------------------
    # (f) ClosureSubject schema forbids role="log_seal" and log_id
    # ------------------------------------------------------------------
    log_seal_subj = {
        "subject_kind": "role",
        "role": "log_seal",
        "name": eco["iss_name"],
        "registration": eco["iss_reg"],
        "log_id": l0,
        "cutoff_height": 749985,
    }
    sch_err = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/ClosureSubject", log_seal_subj, require_jsonschema=True)
    assert sch_err == "WIRE_MEMBER", sch_err
    print(f"[POS-F] ClosureSubject schema rejects role='log_seal' / log_id: {sch_err}")

    print("PASS: H-01 reproduced cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

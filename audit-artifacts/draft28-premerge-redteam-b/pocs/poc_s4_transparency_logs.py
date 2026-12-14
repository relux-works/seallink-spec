#!/usr/bin/env python3
"""Phase-2 Surface S4 Part 2: 0x14 Transparency Logs, Fraud Proofs, TEA, 0x0b(log_seal), SRI.

Tests: H-S4-03, H-S4-04, H-S4-05, H-S4-07, H-S4-08, H-S4-10, NB-S4-03, NB-S4-04.
Pure PUBLIC API tests against unmodified $WT with strict Draft 2020-12 jsonschema active.
Zero private _helper() calls, zero monkey-patching.
"""
import copy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from lib_s4_common import (
    sl, sv, NET, GEN,
    H, make_key, make_base_chain, make_opret, sign_bip340,
    add_name_history, add_tx, make_w_input,
)


def make_notary_act(notary_pin: dict, role_k: dict, *, lifecycle: str = "log_tracked",
                    log_id: str | None = None, seal: dict | None = None, target_label: str = "art-1") -> dict:
    art_id = {"scheme": "sha256", "digest": H(target_label)}
    tid = sl.artifact_target_id(art_id)
    p = {
        "type": "seallink-notary/1",
        "network": NET,
        "genesis": GEN,
        "act_kind": "artifact-notarization",
        "notary": copy.deepcopy(notary_pin),
        "target_sha256": tid,
        "lifecycle": lifecycle,
        "tip_height": 15,
        "tip_hash": H("blk-15"),
        "attested_at": 1795210000,
        "details": {
            "kind": "artifact-notarization",
            "artifact_identity": art_id,
            "claims": [{"claim_id": "build/ok", "verdict": "pass"}],
        },
    }
    if log_id is not None:
        p["log_id"] = log_id
    if seal is not None:
        p["notary_seal"] = seal
    return sign_bip340(p, role_k)


def make_rev(issuer_pin: dict, role_k: dict, log_id: str, denial_key: str, state_seq: int,
             *, prev_record_id: str | None = None, role: str = "notary", reason: str = "revoked") -> dict:
    p = {
        "type": "seallink-log-revocation/1",
        "network": NET,
        "genesis": GEN,
        "role": role,
        "issuer": copy.deepcopy(issuer_pin),
        "log_id": log_id,
        "denial_key": denial_key,
        "state_seq": state_seq,
        "reason_code": reason,
        "issued_at": 1795210000 + state_seq,
    }
    if prev_record_id is not None:
        p["prev_record_id"] = prev_record_id
    return sign_bip340(p, role_k)


def make_reinst(issuer_pin: dict, role_k: dict, log_id: str, denial_key: str, state_seq: int,
                prev_record_id: str, *, role: str = "notary", reason: str = "reinstated") -> dict:
    p = {
        "type": "seallink-log-reinstatement/1",
        "network": NET,
        "genesis": GEN,
        "role": role,
        "issuer": copy.deepcopy(issuer_pin),
        "log_id": log_id,
        "denial_key": denial_key,
        "state_seq": state_seq,
        "prev_record_id": prev_record_id,
        "reason_code": reason,
        "issued_at": 1795210000 + state_seq,
    }
    return sign_bip340(p, role_k)


class LogEpochBuilder:
    """Clean public-API builder for 0x14 transparency log epochs on ChainView."""
    def __init__(self, ch: dict, issuer_pin: dict, role: str, seal_k: dict, *,
                 gen_txid: str | None = None, gen_vout: int = 0, gen_h: int = 12,
                 pred_lid: str | None = None, pred_term_dr: str | None = None,
                 initial_smt: dict[str, str] | None = None):
        self.ch = ch
        self.issuer_pin = copy.deepcopy(issuer_pin)
        self.role = role
        self.seal_k = seal_k
        self.pred_lid = pred_lid
        self.pred_term_dr = pred_term_dr
        if gen_txid is None:
            k_f = make_key(f"gen-fund-{issuer_pin['name']}-{gen_h}")
            gen_txid = H(f"gen-tx-{issuer_pin['name']}-{gen_h}-{pred_lid or 'root'}")
            add_tx(ch, gen_txid, h=gen_h, inputs=[make_w_input(H(f"gf-{gen_txid}"), 0, k_f)],
                   outputs={str(gen_vout): {"script_pubkey_hex": seal_k["p2wpkh_spk"], "value_sat": 10000}})
        self.gen_op = {"txid": gen_txid, "vout": gen_vout}
        self.log_id = sl.compute_log_id(
            NET, GEN, role, issuer_pin["name"], issuer_pin["registration"], self.gen_op,
            predecessor_log_id=pred_lid, predecessor_terminal_denials_root=pred_term_dr,
        )
        self.prev_op = copy.deepcopy(self.gen_op)
        self.prev_sid: str | None = None
        self.ckpt_leaves: list[bytes] = []
        self.cum_entries = 0
        self.smt: dict[str, str] = dict(initial_smt or {})
        self.cps: list[dict] = []  # list of {env, txid, h, batch_proofs, smt_snap, leaves_snap}

    def fork_at(self, ch_fork: dict, cp: dict) -> "LogEpochBuilder":
        """Create a forked copy of this local test builder rewound to `cp`."""
        cloned = copy.deepcopy(self)
        cloned.ch = ch_fork
        cloned.cps = [cp]
        cloned.prev_op = {"txid": cp["txid"], "vout": 1}
        cloned.prev_sid = cp["sid"]
        cloned.ckpt_leaves = [sl.ckpt_leaf(cp["env"]["payload"]["seq"], cp["sid"])]
        cloned.smt = dict(cp["smt_snap"])
        return cloned

    def append_cp(self, h: int, role_k: dict, *, batch_items: list[tuple[int, dict]] | None = None,
                  smt_updates: dict[str, str] | None = None, smt_override: dict[str, str] | None = None,
                  terminal: bool = False, handover: bool = False,
                  seq_override: int | None = None, txid_label: str | None = None,
                  prev_op_override: dict | None = None, prev_sid_override: str | None = None) -> dict:
        seq = seq_override if seq_override is not None else (len(self.cps) + 1)
        items = batch_items or []
        if items:
            digs = [sl.log_entry_digest(k_b, sl.content_addr(obj)) for k_b, obj in items]
            b_root, b_proofs = sl.build_log_batch_root(digs)
        else:
            b_root, b_proofs = sl.EMPTY_BATCH_ROOT, {}
        if smt_override is not None:
            self.smt = dict(smt_override)
        elif smt_updates:
            self.smt.update(smt_updates)
        d_root = sl.smt_root(self.smt)
        c_root = sl.EMPTY_CHECKPOINTS_ROOT if not self.ckpt_leaves else sl.rfc9162_mth(self.ckpt_leaves).hex()
        cum = self.cum_entries + len(items)
        use_prev_op = prev_op_override if prev_op_override is not None else self.prev_op
        p = {
            "type": "seallink-log-checkpoint/1",
            "network": NET,
            "genesis": GEN,
            "role": self.role,
            "issuer": {**copy.deepcopy(self.issuer_pin), "role_policy": role_k["bip340_pol"]},
            "log_id": self.log_id,
            "genesis_seal_outpoint": copy.deepcopy(self.gen_op),
            "seq": seq,
            "prev_log_outpoint": copy.deepcopy(use_prev_op),
            "terminal": terminal,
            "batch_count": len(items),
            "cumulative_entries_count": cum,
            "batch_root": b_root,
            "denials_root": d_root,
            "checkpoints_root": c_root,
        }
        if seq >= 2:
            p["prev_checkpoint_id"] = prev_sid_override if prev_sid_override is not None else self.prev_sid
        if self.pred_lid is not None:
            p["predecessor_log_id"] = self.pred_lid
            if seq == 1:
                p["predecessor_terminal_denials_root"] = self.pred_term_dr
        if not terminal:
            p["next_log_vout"] = 1
            p["next_log_policy"] = copy.deepcopy(self.seal_k["owner_pol"])
        elif handover:
            p["handover_next_vout"] = 1
            p["handover_next_policy"] = copy.deepcopy(self.seal_k["owner_pol"])

        cp_env = sign_bip340(p, role_k)
        caddr = sl.content_addr(cp_env)
        txid = H(txid_label or f"cp-{self.log_id[:8]}-s{seq}-h{h}-{caddr[:8]}")
        outs = {"0": {"script_pubkey_hex": make_opret(0x14, caddr), "value_sat": 0}}
        if (not terminal) or handover:
            outs["1"] = {"script_pubkey_hex": self.seal_k["p2wpkh_spk"], "value_sat": 10000}
        prev_tx = self.ch["txs"][use_prev_op["txid"]]
        prev_tx["outputs"][str(use_prev_op["vout"])]["spent_by_txid"] = txid
        add_tx(self.ch, txid, h=h, inputs=[make_w_input(use_prev_op["txid"], use_prev_op["vout"], self.seal_k)], outputs=outs)

        sid = sl.checkpoint_state_id(p)
        leaves_snap = list(self.ckpt_leaves)
        smt_snap = dict(self.smt)
        rec = {
            "env": cp_env, "txid": txid, "h": h, "seq": seq, "sid": sid,
            "batch_proofs": b_proofs, "smt_snap": smt_snap, "leaves_snap": leaves_snap,
        }
        self.cps.append(rec)
        self.prev_op = {"txid": txid, "vout": 1}
        self.prev_sid = sid
        self.ckpt_leaves.append(sl.ckpt_leaf(seq, sid))
        self.cum_entries = cum
        return rec


# =============================================================================
# TEST 1: H-S4-03 — Mode 2c Honest Log False Conviction Check (Code Safe vs Spec Defect)
# =============================================================================
def test_h_s4_03():
    print("\n=== TEST H-S4-03: Mode 2c rec_b == rev after 0x0b (Code Safe vs SPEC-05:227/239 Defect) ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_own = make_key("s403-own")
    k1 = make_key("s403-k1")
    k2 = make_key("s403-k2")
    k_seal = make_key("s403-seal")

    # h=10: link.notary=k1; h=25: 0x0b(notary, k1, h_c=24) + rotate to k2
    reg = add_name_history(ch, "id/notary403", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k1["xpk"]}}},
        {"h": 25, "owner_k": k_own, "val": {"link": {"notary": k2["xpk"]}},
         "0x0b_role": "notary", "0x0b_hc": 24, "0x0b_pol": k1["bip340_pol"]},
    ])
    iss_pin = {"name": "id/notary403", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k1["bip340_pol"]}
    log = LogEpochBuilder(ch, iss_pin, "notary", k_seal, gen_h=12)
    dk = f"target:{H('art403')}|*"
    rev1 = make_rev(iss_pin, k1, log.log_id, dk, 1)
    # h=20: honest cp_1 inserts rev1 into batch_root AND denials_root
    cp1 = log.append_cp(20, k1, batch_items=[(0x02, rev1)], smt_updates={dk: sl.content_addr(rev1)})
    # h=30: honest adjacent cp_2 (signed by k2) keeps rev1 untouched in denials_root
    cp2 = log.append_cp(30, k2)

    # Attacker submits Mode 2 fraud proof with rec_b == rev1 and rec_b_inclusion omitted!
    bp = cp1["batch_proofs"][sl.log_entry_digest(0x02, sl.content_addr(rev1))]
    sp = sl.smt_prove(cp2["smt_snap"], dk)
    fraud = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log.log_id, "genesis_seal_outpoint": log.gen_op,
        "fraud_mode": "revocation_omission",
        "cp_a": cp1["env"], "cp_a_txid": cp1["txid"],
        "cp_b": cp2["env"], "cp_b_txid": cp2["txid"],
        "revocation": rev1, "batch_proof": bp, "smt_proof": sp, "rec_b": rev1,
    }
    j = sv.FencedJournal(H("j-s403"), chain_scope=(NET, GEN))
    res = v.verify_log_fraud(fraud, sv.ChainView(ch), journal=j)
    print(f"  Code verdict on honest log (rec_b == rev1, delta=1, 0x0b at h=25): {res.verdict}/{res.refusal_code}, closures={len(j.closures)}")
    assert res.verdict == "REFUSE" and res.refusal_code == "CHAIN_FRAME_INVALID" and len(j.closures) == 0

    # Paired positive control: if dishonest cp_2 ACTUALLY overwrites dk with a post-0x0b k1-signed reinst at h=30, it IS convicted!
    reinst_evil = make_reinst(iss_pin, k1, log.log_id, dk, 2, sl.content_addr(rev1))
    ch_evil = copy.deepcopy(ch)
    log_e = log.fork_at(ch_evil, cp1)
    cp2_evil = log_e.append_cp(30, k2, batch_items=[(0x03, reinst_evil)], smt_updates={dk: sl.content_addr(reinst_evil)}, txid_label="s403-evil")
    fraud_evil = {
        **fraud, "cp_b": cp2_evil["env"], "cp_b_txid": cp2_evil["txid"],
        "smt_proof": sl.smt_prove(cp2_evil["smt_snap"], dk), "rec_b": reinst_evil,
    }
    j_e = sv.FencedJournal(H("j-s403-e"), chain_scope=(NET, GEN))
    res_e = v.verify_log_fraud(fraud_evil, sv.ChainView(ch_evil), journal=j_e)
    print(f"  Control dishonest log (post-0x0b k1 reinst at h=30): {res_e.verdict}, closures={len(j_e.closures)}")
    assert res_e.verdict == "ADMIT" and len(j_e.closures) == 1


# =============================================================================
# TEST 2: H-S4-04 — Dishonest-Log Evasion via Retired-Key Interval Widening
# =============================================================================
def test_h_s4_04():
    print("\n=== TEST H-S4-04: Retired-Key Interval Widening Evasion (Genesis, Mode 2c, Mode 3) ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_own = make_key("s404-own")
    k1 = make_key("s404-k1")
    k2 = make_key("s404-k2")
    k_seal = make_key("s404-seal")

    # h=10: link.notary=k1; h=50: ROUTINE rotation k1 -> k2 (NO 0x0b!)
    reg = add_name_history(ch, "id/notary404", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k1["xpk"]}}},
        {"h": 50, "owner_k": k_own, "val": {"link": {"notary": k2["xpk"]}}},
    ])
    iss_k1 = {"name": "id/notary404", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k1["bip340_pol"]}
    iss_k2 = {"name": "id/notary404", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k2["bip340_pol"]}

    # Part 1: Genesis (seq == 1) Poisoning at h=150 committing rec_b signed by RETIRED k1 (rotated 100 blocks ago at h=50!)
    log_g = LogEpochBuilder(ch, iss_k2, "notary", k_seal, gen_h=140)
    act_g = make_notary_act(iss_k2, k2, log_id=log_g.log_id, target_label="art404-g")
    dk_g = f"act:{sl.object_id(act_g['payload'])}|*"
    rev_retired = make_rev(iss_k1, k1, log_g.log_id, dk_g, 1)
    cp1_g = log_g.append_cp(150, k2, batch_items=[(0x01, act_g), (0x02, rev_retired)],
                            smt_updates={dk_g: sl.content_addr(rev_retired)})

    # Live client trying to verify act_g against cp1_g (h=150) FAILS CHAIN_FRAME_INVALID because k1 is NOT active at h=150!
    log_ctx_g = {
        "checkpoint": cp1_g["env"], "checkpoint_txid": cp1_g["txid"],
        "batch_proof": cp1_g["batch_proofs"][sl.log_entry_digest(0x01, sl.content_addr(act_g))],
        "smt_proof": sl.smt_prove(cp1_g["smt_snap"], dk_g),
        "state_record": rev_retired,
    }
    r_live_g = v.verify_notary_act(act_g, None, sv.ChainView(ch), log_ctx=log_ctx_g)
    # Watchdog attempts Mode 3 Genesis fraud proof -> EVADED (REFUSE/CHAIN_FRAME_INVALID)!
    fraud_g = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log_g.log_id, "genesis_seal_outpoint": log_g.gen_op,
        "fraud_mode": "illegal_reversion",
        "cp_b": cp1_g["env"], "cp_b_txid": cp1_g["txid"],
        "smt_proof_b": sl.smt_prove(cp1_g["smt_snap"], dk_g),
        "rec_b": rev_retired,
    }
    r_fraud_g = v.verify_log_fraud(fraud_g, sv.ChainView(ch))
    # Control: if rec_b was signed by a NEVER-ACTIVE stranger key k_stranger, Mode 3 Genesis CONVICTS (ADMIT)!
    k_stranger = make_key("s404-stranger")
    iss_str = {**iss_k1, "role_policy": k_stranger["bip340_pol"]}
    ch_ctrl = copy.deepcopy(ch)
    log_gc = LogEpochBuilder(ch_ctrl, iss_k2, "notary", make_key("s404-seal-c"), gen_h=140)
    rev_str = make_rev(iss_str, k_stranger, log_gc.log_id, dk_g, 1)
    cp1_gc = log_gc.append_cp(150, k2, batch_items=[(0x02, rev_str)], smt_updates={dk_g: sl.content_addr(rev_str)})
    fraud_gc = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log_gc.log_id, "genesis_seal_outpoint": log_gc.gen_op,
        "fraud_mode": "illegal_reversion",
        "cp_b": cp1_gc["env"], "cp_b_txid": cp1_gc["txid"],
        "smt_proof_b": sl.smt_prove(cp1_gc["smt_snap"], dk_g), "rec_b": rev_str,
    }
    r_fraud_gc = v.verify_log_fraud(fraud_gc, sv.ChainView(ch_ctrl))
    print(f"  Part 1 Genesis  live={r_live_g.refusal_code}, Mode3(retired k1)={r_fraud_g.verdict}/{r_fraud_g.refusal_code}, control(stranger)={r_fraud_gc.verdict}")
    assert r_live_g.verdict == "REFUSE" and r_live_g.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_fraud_g.verdict == "REFUSE" and r_fraud_g.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_fraud_gc.verdict == "ADMIT"

    # Part 2: Mode 2c & Mode 3 evasion EVEN WITH EXACT rec_b_inclusion at h_intro=150!
    log_m2 = LogEpochBuilder(ch, iss_k1, "notary", make_key("s404-seal-m2"), gen_h=15)
    dk2 = f"target:{H('art404-m2')}|*"
    rev_a = make_rev(iss_k1, k1, log_m2.log_id, dk2, 1)
    cp_a = log_m2.append_cp(20, k1, batch_items=[(0x02, rev_a)], smt_updates={dk2: sl.content_addr(rev_a)})
    # At h=150 (100 blocks after k1->k2 routine rotation at h=50!), dishonest cp_b overwrites dk2 with k1-signed reinst_b!
    reinst_b = make_reinst(iss_k1, k1, log_m2.log_id, dk2, 2, sl.content_addr(rev_a))
    cp_b = log_m2.append_cp(150, k2, batch_items=[(0x03, reinst_b)], smt_updates={dk2: sl.content_addr(reinst_b)})
    sri_b = {
        "checkpoint": cp_b["env"], "checkpoint_txid": cp_b["txid"],
        "batch_proof": cp_b["batch_proofs"][sl.log_entry_digest(0x03, sl.content_addr(reinst_b))],
    }
    fraud_m2 = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log_m2.log_id, "genesis_seal_outpoint": log_m2.gen_op,
        "fraud_mode": "revocation_omission",
        "cp_a": cp_a["env"], "cp_a_txid": cp_a["txid"],
        "cp_b": cp_b["env"], "cp_b_txid": cp_b["txid"],
        "revocation": rev_a,
        "batch_proof": cp_a["batch_proofs"][sl.log_entry_digest(0x02, sl.content_addr(rev_a))],
        "smt_proof": sl.smt_prove(cp_b["smt_snap"], dk2),
        "rec_b": reinst_b,
        "rec_b_inclusion": sri_b,
    }
    fraud_m3 = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log_m2.log_id, "genesis_seal_outpoint": log_m2.gen_op,
        "fraud_mode": "illegal_reversion",
        "cp_a": cp_a["env"], "cp_a_txid": cp_a["txid"],
        "cp_b": cp_b["env"], "cp_b_txid": cp_b["txid"],
        "rec_a": rev_a,
        "smt_proof_a": sl.smt_prove(cp_a["smt_snap"], dk2),
        "smt_proof_b": sl.smt_prove(cp_b["smt_snap"], dk2),
        "rec_b": reinst_b,
        "rec_b_inclusion": sri_b,
    }
    r_m2 = v.verify_log_fraud(fraud_m2, sv.ChainView(ch))
    r_m3 = v.verify_log_fraud(fraud_m3, sv.ChainView(ch))
    print(f"  Part 2 With exact SRI(h=150): Mode2c={r_m2.verdict}/{r_m2.refusal_code}, Mode3={r_m3.verdict}/{r_m3.refusal_code}")
    assert r_m2.verdict == "REFUSE" and r_m2.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_m3.verdict == "REFUSE" and r_m3.refusal_code == "CHAIN_FRAME_INVALID"

    # Part 3: Cross-epoch delta == 1 with 0x0b (L0_term -> L1 seq 1 -> L1 seq 2) — verify code DEFENDS this!
    ch_ce = make_base_chain(tip_h=200)
    reg_ce = add_name_history(ch_ce, "id/notary404ce", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k1["xpk"]}}},
        {"h": 25, "owner_k": k_own, "val": {"link": {"notary": k2["xpk"]}},
         "0x0b_role": "notary", "0x0b_hc": 24, "0x0b_pol": k1["bip340_pol"]},
    ])
    iss_ce = {"name": "id/notary404ce", "registration": reg_ce, "owner_policy": k_own["owner_pol"], "role_policy": k1["bip340_pol"]}
    l0 = LogEpochBuilder(ch_ce, iss_ce, "notary", make_key("s404-ce-s0"), gen_h=12)
    dk_ce = f"target:{H('art404-ce')}|*"
    rev_ce = make_rev(iss_ce, k1, l0.log_id, dk_ce, 1)
    l0_term = l0.append_cp(20, k1, batch_items=[(0x02, rev_ce)], smt_updates={dk_ce: sl.content_addr(rev_ce)}, terminal=True, handover=True)
    l1 = LogEpochBuilder(ch_ce, iss_ce, "notary", l0.seal_k, gen_txid=l0_term["txid"], gen_vout=1,
                         pred_lid=l0.log_id, pred_term_dr=l0_term["env"]["payload"]["denials_root"], initial_smt=l0_term["smt_snap"])
    l1_cp1 = l1.append_cp(28, k2)
    reinst_ce = make_reinst(iss_ce, k1, l1.log_id, dk_ce, 2, sl.content_addr(rev_ce))
    l1_cp2 = l1.append_cp(35, k2, batch_items=[(0x03, reinst_ce)], smt_updates={dk_ce: sl.content_addr(reinst_ce)})
    fraud_ce = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": l1.log_id, "genesis_seal_outpoint": l1.gen_op,
        "predecessor_log_id": l0.log_id,
        "fraud_mode": "illegal_reversion",
        "cp_a": l0_term["env"], "cp_a_txid": l0_term["txid"],
        "cp_b": l1_cp2["env"], "cp_b_txid": l1_cp2["txid"],
        "rec_a": rev_ce,
        "smt_proof_a": sl.smt_prove(l0_term["smt_snap"], dk_ce),
        "smt_proof_b": sl.smt_prove(l1_cp2["smt_snap"], dk_ce),
        "rec_b": reinst_ce,
        "predecessor_chain": [{"checkpoint": l0_term["env"], "checkpoint_txid": l0_term["txid"]}],
    }
    r_ce = v.verify_log_fraud(fraud_ce, sv.ChainView(ch_ce))
    print(f"  Part 3 Cross-epoch delta==1 (0x0b at h=25, L1 seq 2 at h=35, no SRI): {r_ce.verdict}/{r_ce.refusal_code} (DEFENDED)")
    assert r_ce.verdict == "ADMIT"


# =============================================================================
# TEST 3: H-S4-05 — 0x0b(log_seal) Terminal Rollback Ratchet Paradox + TEA Deadlock
#         & NB-S4-04 (rollback down to seq == TEA.seq + 1 demands head_inclusion_proof)
# =============================================================================
def test_h_s4_05_and_nb_s4_04():
    print("\n=== TEST H-S4-05 (0x0b(log_seal) Terminal Rollback Paradox) & NB-S4-04 ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch_pre = make_base_chain(tip_h=200)
    k_own = make_key("s405-own")
    k_role = make_key("s405-role")
    k_seal = make_key("s405-seal")

    reg = add_name_history(ch_pre, "id/notary405", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}},
    ])
    iss = {"name": "id/notary405", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k_role["bip340_pol"]}
    log = LogEpochBuilder(ch_pre, iss, "notary", k_seal, gen_h=12)
    cp1 = log.append_cp(15, k_role)
    # Honest terminal handover checkpoint at h=20!
    cp2 = log.append_cp(20, k_role, terminal=True, handover=True)
    # Attacker steals seal_k + role_k at h=25 and mines rogue post-terminal cp3 (seq=3, log_id=L0) spending cp2:1!
    cp3 = log.append_cp(25, k_role)

    # Warm verifier V1 cold-starts at cp3 BEFORE 0x0b(log_seal) lands -> ADMITS cp3 (persists max_seq=3, confirmed_height=25)!
    j_warm = sv.FencedJournal(H("j-s405-warm"), chain_scope=(NET, GEN))
    r_seed = v.verify_log_checkpoint(cp3["env"], cp3["txid"], sv.ChainView(ch_pre), journal=j_warm, is_head=True)
    print(f"  Warm verifier admits rogue cp3 pre-0x0b: {r_seed.verdict}, max_seq={j_warm.log_heads[log.log_id]['max_seq']}, h={j_warm.log_heads[log.log_id]['confirmed_height']}")
    assert r_seed.verdict == "ADMIT" and j_warm.log_heads[log.log_id]["max_seq"] == 3

    # Owner detects compromise and confirms 0x0b(role="log_seal", h_c=25) at h=28!
    ch_post = copy.deepcopy(ch_pre)
    # Rebuild name history on ch_post with 0x0b(log_seal, h_c=25) at h=28
    reg_post = add_name_history(ch_post, "id/notary405", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}},
        {"h": 28, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}},
         "0x0b_role": "log_seal", "0x0b_hc": 25},
    ])
    assert reg_post == reg

    # Cold verifier V2 verifies frozen terminal head cp2 (h=20 < h_c=25): ADMITS cleanly!
    r_cold = v.verify_log_checkpoint(cp2["env"], cp2["txid"], sv.ChainView(ch_post), journal=None, is_head=True)
    # Warm verifier V1 verifies THE EXACT SAME honest frozen terminal head cp2:
    # BUG: Permanently writes LOG_COMPROMISED and bricks L0!
    r_warm = v.verify_log_checkpoint(cp2["env"], cp2["txid"], sv.ChainView(ch_post), journal=j_warm, is_head=True)
    print(f"  Frozen terminal cp2 (h=20 < h_c=25): COLD={r_cold.verdict} (frozen={r_cold.details.get('frozen_by_log_seal')}), WARM={r_warm.verdict}/{r_warm.refusal_code}, warm_closures={len(j_warm.closures)}")
    assert r_cold.verdict == "ADMIT" and r_cold.details.get("frozen_by_log_seal") is True
    assert r_warm.verdict == "REFUSE" and r_warm.refusal_code == "LOG_COMPROMISED"
    assert any(c.get("cause") == "LOG_COMPROMISED" for c in j_warm.closures.values())

    # Part 2 (TEA at h_TEA=25 >= h_c=22): Deadlocks both cp3 (CRED_ISSUER_CLOSED) and cp2 (CHAIN_FRAME_INVALID)!
    tea_at_cp3 = {
        "log_id": log.log_id, "root_log_id": log.log_id, "seq": 3, "terminal": False,
        "issuer_name": "id/notary405", "issuer_registration": reg,
        "genesis_seal_outpoint": log.gen_op,
        "checkpoint_state_id": cp3["sid"], "checkpoint_txid": cp3["txid"],
        "denials_root": cp3["env"]["payload"]["denials_root"],
        "checkpoints_root": cp3["env"]["payload"]["checkpoints_root"],
        "log_root_height": 15,
    }
    r_tea_cp3 = v.verify_log_checkpoint(cp3["env"], cp3["txid"], sv.ChainView(ch_post), trusted_epoch_anchor=tea_at_cp3, is_head=True)
    r_tea_cp2 = v.verify_log_checkpoint(cp2["env"], cp2["txid"], sv.ChainView(ch_post), trusted_epoch_anchor=tea_at_cp3, is_head=True)
    print(f"  Part 2 TEA(h=25 >= h_c=25): cp3={r_tea_cp3.refusal_code}, cp2={r_tea_cp2.refusal_code}")
    assert r_tea_cp3.refusal_code == "CRED_ISSUER_CLOSED"
    assert r_tea_cp2.refusal_code == "CHAIN_FRAME_INVALID"

    # NB-S4-04: Non-terminal rollback down to seq=2 == TEA.seq + 1 (TEA at seq=1) unnecessarily refuses CHAIN_FRAME_INVALID without head_inclusion_proof!
    ch_nt = make_base_chain(tip_h=200)
    reg_nt = add_name_history(ch_nt, "id/notary405nt", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}},
    ])
    iss_nt = {"name": "id/notary405nt", "registration": reg_nt, "owner_policy": k_own["owner_pol"], "role_policy": k_role["bip340_pol"]}
    log_nt = LogEpochBuilder(ch_nt, iss_nt, "notary", make_key("s405-nt-s"), gen_h=12)
    nt1 = log_nt.append_cp(15, k_role)
    ch_nt1 = copy.deepcopy(ch_nt)
    nt2 = log_nt.append_cp(20, k_role)  # non-terminal seq=2
    ch_nt2 = copy.deepcopy(ch_nt)
    nt3 = log_nt.append_cp(25, k_role)
    tea_nt1 = {
        "log_id": log_nt.log_id, "root_log_id": log_nt.log_id, "seq": 1, "terminal": False,
        "issuer_name": "id/notary405nt", "issuer_registration": reg_nt,
        "genesis_seal_outpoint": log_nt.gen_op,
        "checkpoint_state_id": nt1["sid"], "checkpoint_txid": nt1["txid"],
        "denials_root": nt1["env"]["payload"]["denials_root"],
        "checkpoints_root": nt1["env"]["payload"]["checkpoints_root"],
        "log_root_height": 15,
    }
    j_nt = sv.FencedJournal(H("j-nb04"), chain_scope=(NET, GEN))
    assert v.verify_log_checkpoint(nt1["env"], nt1["txid"], sv.ChainView(ch_nt1), journal=j_nt, trusted_epoch_anchor=tea_nt1).verdict == "ADMIT"
    assert v.verify_log_checkpoint(nt2["env"], nt2["txid"], sv.ChainView(ch_nt2), journal=j_nt, trusted_epoch_anchor=tea_nt1).verdict == "ADMIT"
    assert v.verify_log_checkpoint(nt3["env"], nt3["txid"], sv.ChainView(ch_nt), journal=j_nt, trusted_epoch_anchor=tea_nt1).verdict == "ADMIT"
    # Now add 0x0b(log_seal, h_c=25) at h=28
    ch_nt_post = copy.deepcopy(ch_nt)
    add_name_history(ch_nt_post, "id/notary405nt", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}},
        {"h": 28, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}, "0x0b_role": "log_seal", "0x0b_hc": 25},
    ])
    # Cold verifier with TEA(seq=1) ADMITS consecutive nt2 (seq=2) WITHOUT head_inclusion_proof!
    r_nt_cold = v.verify_log_checkpoint(nt2["env"], nt2["txid"], sv.ChainView(ch_nt_post), journal=None, trusted_epoch_anchor=tea_nt1)
    # Warm verifier rolling back from nt3 -> nt2 (seq=2 == TEA.seq+1) REFUSES CHAIN_FRAME_INVALID without head_inclusion_proof!
    r_nt_warm = v.verify_log_checkpoint(nt2["env"], nt2["txid"], sv.ChainView(ch_nt_post), journal=j_nt, trusted_epoch_anchor=tea_nt1)
    print(f"  NB-S4-04 TEA(seq=1) -> nt2(seq=2) no-HIP: COLD={r_nt_cold.verdict}, WARM_ROLLBACK={r_nt_warm.verdict}/{r_nt_warm.refusal_code}")
    assert r_nt_cold.verdict == "ADMIT"
    assert r_nt_warm.verdict == "REFUSE" and r_nt_warm.refusal_code == "CHAIN_FRAME_INVALID"


# =============================================================================
# TEST 4: H-S4-07 — Mode 2 & Mode 3 prev_record_id Linkage at delta >= 2
# =============================================================================
def test_h_s4_07():
    print("\n=== TEST H-S4-07: prev_record_id Linkage at delta==2 & Mode 2 (Code Convicts vs SPEC-05:237/227) ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_own = make_key("s407-own")
    k_role = make_key("s407-role")
    k_seal = make_key("s407-seal")
    reg = add_name_history(ch, "id/notary407", [{"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}}])
    iss = {"name": "id/notary407", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k_role["bip340_pol"]}
    log = LogEpochBuilder(ch, iss, "notary", k_seal, gen_h=12)
    dk = f"target:{H('art407')}|*"
    rev1 = make_rev(iss, k_role, log.log_id, dk, 1)
    cp1 = log.append_cp(20, k_role, batch_items=[(0x02, rev1)], smt_updates={dk: sl.content_addr(rev1)})
    cp2 = log.append_cp(25, k_role)  # empty intermediate -> delta = 2!
    # Dishonest cp3 commits reinst(state_seq=2) with FORGED prev_record_id != content_addr(rev1)!
    reinst_bad_link = make_reinst(iss, k_role, log.log_id, dk, 2, H("forged-shadow-rev"))
    cp3 = log.append_cp(30, k_role, batch_items=[(0x03, reinst_bad_link)], smt_updates={dk: sl.content_addr(reinst_bad_link)})

    fraud_m3 = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log.log_id, "genesis_seal_outpoint": log.gen_op,
        "fraud_mode": "illegal_reversion",
        "cp_a": cp1["env"], "cp_a_txid": cp1["txid"],
        "cp_b": cp3["env"], "cp_b_txid": cp3["txid"],
        "rec_a": rev1,
        "smt_proof_a": sl.smt_prove(cp1["smt_snap"], dk),
        "smt_proof_b": sl.smt_prove(cp3["smt_snap"], dk),
        "rec_b": reinst_bad_link,
    }
    fraud_m2 = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log.log_id, "genesis_seal_outpoint": log.gen_op,
        "fraud_mode": "revocation_omission",
        "cp_a": cp1["env"], "cp_a_txid": cp1["txid"],
        "cp_b": cp3["env"], "cp_b_txid": cp3["txid"],
        "revocation": rev1,
        "batch_proof": cp1["batch_proofs"][sl.log_entry_digest(0x02, sl.content_addr(rev1))],
        "smt_proof": sl.smt_prove(cp3["smt_snap"], dk),
        "rec_b": reinst_bad_link,
    }
    r_m3 = v.verify_log_fraud(fraud_m3, sv.ChainView(ch))
    r_m2 = v.verify_log_fraud(fraud_m2, sv.ChainView(ch))
    print(f"  delta=2 forged prev_record_id: Mode3={r_m3.verdict}, Mode2={r_m2.verdict} (code convicts, contradicting SPEC-05:237 & :227)")
    assert r_m3.verdict == "ADMIT" and r_m2.verdict == "ADMIT"

    # Control: valid prev_record_id == content_addr(rev1) refuses CHAIN_FRAME_INVALID (honest log protected!)
    ch_ok = copy.deepcopy(ch)
    log_ok = LogEpochBuilder(ch_ok, iss, "notary", make_key("s407-seal-ok"), gen_h=12)
    rev1_ok = make_rev(iss, k_role, log_ok.log_id, dk, 1)
    cp1_ok = log_ok.append_cp(20, k_role, batch_items=[(0x02, rev1_ok)], smt_updates={dk: sl.content_addr(rev1_ok)})
    cp2_ok = log_ok.append_cp(25, k_role)
    reinst_ok = make_reinst(iss, k_role, log_ok.log_id, dk, 2, sl.content_addr(rev1_ok))
    cp3_ok = log_ok.append_cp(30, k_role, batch_items=[(0x03, reinst_ok)], smt_updates={dk: sl.content_addr(reinst_ok)})
    fraud_m3_ok = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log_ok.log_id, "genesis_seal_outpoint": log_ok.gen_op,
        "fraud_mode": "illegal_reversion",
        "cp_a": cp1_ok["env"], "cp_a_txid": cp1_ok["txid"],
        "cp_b": cp3_ok["env"], "cp_b_txid": cp3_ok["txid"],
        "rec_a": rev1_ok,
        "smt_proof_a": sl.smt_prove(cp1_ok["smt_snap"], dk),
        "smt_proof_b": sl.smt_prove(cp3_ok["smt_snap"], dk),
        "rec_b": reinst_ok,
    }
    r_m3_ok = v.verify_log_fraud(fraud_m3_ok, sv.ChainView(ch_ok))
    print(f"  Control valid prev_record_id: Mode3={r_m3_ok.verdict}/{r_m3_ok.refusal_code}")
    assert r_m3_ok.verdict == "REFUSE" and r_m3_ok.refusal_code == "CHAIN_FRAME_INVALID"


# =============================================================================
# TEST 5: H-S4-08 — Cross-TEA Mode 2 Fraud Proof Deadlock & Schema Omission
# =============================================================================
def test_h_s4_08():
    print("\n=== TEST H-S4-08: Cross-TEA Mode 2/3 Fraud Deadlock & LogFraudProof Schema Omission ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_own = make_key("s408-own")
    k_role = make_key("s408-role")
    k_seal = make_key("s408-seal")
    reg = add_name_history(ch, "id/notary408", [{"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}}])
    iss = {"name": "id/notary408", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k_role["bip340_pol"]}

    # Lineage L0 -> L1 -> L2:
    # L0 terminates cleanly at seq=1 (h=15)
    l0 = LogEpochBuilder(ch, iss, "notary", k_seal, gen_h=12)
    l0_term = l0.append_cp(15, k_role, terminal=True, handover=True)

    # L1 hands over cleanly at seq=1 (h=20); at seq=2 (terminal, h=25), L1 puts rev1 into batch_root
    # BUT DISHONESTLY OMITS rev1 from denials_root!
    l1 = LogEpochBuilder(ch, iss, "notary", k_seal, gen_txid=l0_term["txid"], gen_vout=1,
                         pred_lid=l0.log_id, pred_term_dr=l0_term["env"]["payload"]["denials_root"], initial_smt=l0_term["smt_snap"])
    l1_cp1 = l1.append_cp(20, k_role)
    dk = f"target:{H('art408')}|*"
    rev1 = make_rev(iss, k_role, l1.log_id, dk, 1)
    l1_term = l1.append_cp(25, k_role, batch_items=[(0x02, rev1)], smt_updates={}, terminal=True, handover=True)

    # L2 hands over cleanly at seq=1 (h=30) inheriting L1's empty denials_root, and advances to seq=2 (h=35)
    l2 = LogEpochBuilder(ch, iss, "notary", k_seal, gen_txid=l1_term["txid"], gen_vout=1,
                         pred_lid=l1.log_id, pred_term_dr=l1_term["env"]["payload"]["denials_root"], initial_smt=l1_term["smt_snap"])
    l2_cp1 = l2.append_cp(30, k_role)
    l2_cp2 = l2.append_cp(35, k_role)

    # Policy-pinned TEA on L2 (seq=1)
    tea_l2 = {
        "log_id": l2.log_id, "root_log_id": l0.log_id, "seq": 1, "terminal": False,
        "issuer_name": "id/notary408", "issuer_registration": reg,
        "genesis_seal_outpoint": l2.gen_op,
        "checkpoint_state_id": l2_cp1["sid"], "checkpoint_txid": l2_cp1["txid"],
        "denials_root": l2_cp1["env"]["payload"]["denials_root"],
        "checkpoints_root": l2_cp1["env"]["payload"]["checkpoints_root"],
        "log_root_height": 15,
        "predecessor_log_id": l1.log_id,
        "predecessor_terminal_denials_root": l1_term["env"]["payload"]["denials_root"],
        "ancestor_log_ids": [l0.log_id, l1.log_id],
    }

    bp_rev = l1_term["batch_proofs"][sl.log_entry_digest(0x02, sl.content_addr(rev1))]
    sp_l2 = sl.smt_prove(l2_cp2["smt_snap"], dk)
    assert sp_l2["state"] == "absent"

    # Control WITHOUT TEA (full predecessor_chain=[L1_term, L0_term]): Mode 2 ADMITS and closes L2!
    fraud_no_tea = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": l2.log_id, "genesis_seal_outpoint": l2.gen_op,
        "predecessor_log_id": l1.log_id,
        "fraud_mode": "revocation_omission",
        "cp_a": l1_term["env"], "cp_a_txid": l1_term["txid"],
        "cp_b": l2_cp2["env"], "cp_b_txid": l2_cp2["txid"],
        "revocation": rev1, "batch_proof": bp_rev, "smt_proof": sp_l2,
        "predecessor_chain": [
            {"checkpoint": l1_term["env"], "checkpoint_txid": l1_term["txid"]},
            {"checkpoint": l0_term["env"], "checkpoint_txid": l0_term["txid"]},
        ],
    }
    j_ctrl = sv.FencedJournal(H("j-s408-ctrl"), chain_scope=(NET, GEN))
    r_ctrl = v.verify_log_fraud(fraud_no_tea, sv.ChainView(ch), journal=j_ctrl)

    # Attempt 1 WITH TEA=L2 and predecessor_chain included -> CHAIN_FRAME_INVALID (L15050)!
    r_tea_1 = v.verify_log_fraud(fraud_no_tea, sv.ChainView(ch), trusted_epoch_anchor=tea_l2)
    # Attempt 2 WITH TEA=L2 and predecessor_chain omitted -> CHAIN_FRAME_INVALID (L15138: L1 not in pred_cps_by_lid)!
    fraud_tea_no_pc = {k: val for k, val in fraud_no_tea.items() if k != "predecessor_chain"}
    r_tea_2 = v.verify_log_fraud(fraud_tea_no_pc, sv.ChainView(ch), trusted_epoch_anchor=tea_l2)
    # Attempt 3 WITH TEA=L2 targeting L1 directly (cp_a=L1_term, cp_b=L1_term) -> CHAIN_FRAME_INVALID (L15089: L2 not in valid_lids)!
    fraud_l1_direct = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": l1.log_id, "genesis_seal_outpoint": l1.gen_op,
        "predecessor_log_id": l0.log_id,
        "fraud_mode": "revocation_omission",
        "cp_a": l1_term["env"], "cp_a_txid": l1_term["txid"],
        "cp_b": l1_term["env"], "cp_b_txid": l1_term["txid"],
        "revocation": rev1, "batch_proof": bp_rev,
        "smt_proof": sl.smt_prove(l1_term["smt_snap"], dk),
        "predecessor_chain": [{"checkpoint": l0_term["env"], "checkpoint_txid": l0_term["txid"]}],
    }
    r_tea_3 = v.verify_log_fraud(fraud_l1_direct, sv.ChainView(ch), trusted_epoch_anchor=tea_l2)
    # Attempt 4: Trying to pass predecessor_terminal_denials_root on LogFraudProof -> WIRE_MEMBER (omitted from schema)!
    fraud_with_dr = {**fraud_tea_no_pc, "predecessor_terminal_denials_root": l0_term["env"]["payload"]["denials_root"]}
    r_tea_4 = v.verify_log_fraud(fraud_with_dr, sv.ChainView(ch), trusted_epoch_anchor=tea_l2)

    print(f"  Control (no TEA): {r_ctrl.verdict}, closures={len(j_ctrl.closures)}")
    print(f"  With TEA(L2): +pred_chain={r_tea_1.refusal_code}, -pred_chain={r_tea_2.refusal_code}, target_L1={r_tea_3.refusal_code}, +pred_dr={r_tea_4.refusal_code}")
    assert r_ctrl.verdict == "ADMIT" and len(j_ctrl.closures) == 1
    assert r_tea_1.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_tea_2.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_tea_3.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_tea_4.refusal_code == "WIRE_MEMBER"


# =============================================================================
# TEST 6: H-S4-10 — Handover L_2(seq=1) Smuggled 0x03 Reinstatement Bypassing 0x0b
# =============================================================================
def test_h_s4_10():
    print("\n=== TEST H-S4-10: Handover L2(seq=1) Smuggled 0x03 Reinstatement Bypassing 0x0b ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=250)
    k_own = make_key("s410-own")
    k1 = make_key("s410-k1")
    k2 = make_key("s410-k2")
    k_seal = make_key("s410-seal")

    # h=10: link.notary=k1; h=150: k1 compromised -> 0x0b(notary, k1, h_c=140) + rotate k1->k2!
    reg = add_name_history(ch, "id/notary410", [
        {"h": 10, "owner_k": k_own, "val": {"link": {"notary": k1["xpk"]}}},
        {"h": 150, "owner_k": k_own, "val": {"link": {"notary": k2["xpk"]}},
         "0x0b_role": "notary", "0x0b_hc": 140, "0x0b_pol": k1["bip340_pol"]},
    ])
    iss_k1 = {"name": "id/notary410", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k1["bip340_pol"]}

    # L1 issues act_1 at h=20 and revokes act_1 at h=50 (terminal handover L1_term)
    l1 = LogEpochBuilder(ch, iss_k1, "notary", k_seal, gen_h=12)
    act1 = make_notary_act(iss_k1, k1, log_id=l1.log_id, target_label="art410")
    act1_id = sl.object_id(act1["payload"])
    dk = f"act:{act1_id}|*"
    l1_cp1 = l1.append_cp(20, k1, batch_items=[(0x01, act1)])
    rev1 = make_rev(iss_k1, k1, l1.log_id, dk, 1)
    l1_term = l1.append_cp(50, k1, batch_items=[(0x02, rev1)], smt_updates={dk: sl.content_addr(rev1)}, terminal=True, handover=True)

    # h=100 (pre-0x0b): L2(seq=1) hands over cleanly (denials_root == L1_term.denials_root so act1 STILL looks revoked!)
    # BUT smuggles 0x03 || content_addr(reinst) (signed by k1) into L2(seq=1).batch_root!
    l2 = LogEpochBuilder(ch, iss_k1, "notary", k_seal, gen_txid=l1_term["txid"], gen_vout=1,
                         pred_lid=l1.log_id, pred_term_dr=l1_term["env"]["payload"]["denials_root"], initial_smt=l1_term["smt_snap"])
    reinst_smuggled = make_reinst(iss_k1, k1, l2.log_id, dk, 2, sl.content_addr(rev1))
    l2_cp1 = l2.append_cp(100, k1, batch_items=[(0x03, reinst_smuggled)], smt_updates={})

    # h=200 (POST-0x0b h_c=140!): L2(seq=2) moves the smuggled k1-signed reinst into denials_root!
    l2_cp2 = l2.append_cp(200, k2, smt_updates={dk: sl.content_addr(reinst_smuggled)})

    # Build log_ctx verifying REVOKED act1 against L2(seq=2) WITH state_record_inclusion pointing to handover L2(seq=1)!
    base_ctx = {
        "checkpoint": l1_cp1["env"], "checkpoint_txid": l1_cp1["txid"],
        "batch_proof": l1_cp1["batch_proofs"][sl.log_entry_digest(0x01, sl.content_addr(act1))],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(l1_term["leaves_snap"], 0),
        "head_checkpoint": l2_cp2["env"], "head_checkpoint_txid": l2_cp2["txid"],
        "predecessor_chain": [{"checkpoint": l1_term["env"], "checkpoint_txid": l1_term["txid"]}],
        "smt_proof": sl.smt_prove(l2_cp2["smt_snap"], dk),
        "state_record": reinst_smuggled,
    }
    sri_handover_seq1 = {
        "checkpoint": l2_cp1["env"], "checkpoint_txid": l2_cp1["txid"],
        "batch_proof": l2_cp1["batch_proofs"][sl.log_entry_digest(0x03, sl.content_addr(reinst_smuggled))],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(l2_cp2["leaves_snap"], 0),
    }

    # Control WITHOUT handover L2(seq=1) SRI: evaluates reinst at h_head=200 -> REFUSES CHAIN_FRAME_INVALID!
    r_ctrl = v.verify_notary_act(act1, None, sv.ChainView(ch), log_ctx=base_ctx)
    # Exploit WITH handover L2(seq=1) SRI: _verify_state_record_inclusion_height accepts handover seq==1 (h=100 < h_c=140)
    # -> ADMITS the revoked notary act, completely erasing revocation & bypassing 0x0b!
    r_exploit = v.verify_notary_act(act1, None, sv.ChainView(ch), log_ctx={**base_ctx, "state_record_inclusion": sri_handover_seq1})
    print(f"  Control (no handover-seq1 SRI): {r_ctrl.verdict}/{r_ctrl.refusal_code}")
    print(f"  Exploit (handover L2 seq==1 SRI): {r_exploit.verdict}/{r_exploit.refusal_code} (REVOCATION ERASED POST-0x0b!)")
    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_exploit.verdict == "ADMIT"


# =============================================================================
# TEST 7: NB-S4-03 — verify_log_fraud Mode 4b seq=2->seq=2 against Warm Journal
#         Returns REFUSE("LOG_COMPROMISED") With ZERO Closures Persisted!
# =============================================================================
def test_nb_s4_03():
    print("\n=== TEST NB-S4-03: verify_log_fraud Mode 4b Same-Seq Equivocation Leaves Warm Journal Unclosed ===")
    v = sv.Tier1Verifier(NET, GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    ch = make_base_chain(tip_h=200)
    k_own = make_key("nb03-own")
    k_role = make_key("nb03-role")
    k_seal = make_key("nb03-seal")
    reg = add_name_history(ch, "id/notarynb03", [{"h": 10, "owner_k": k_own, "val": {"link": {"notary": k_role["xpk"]}}}])
    iss = {"name": "id/notarynb03", "registration": reg, "owner_policy": k_own["owner_pol"], "role_policy": k_role["bip340_pol"]}

    log = LogEpochBuilder(ch, iss, "notary", k_seal, gen_h=12)
    cp1 = log.append_cp(15, k_role)
    cp2 = log.append_cp(20, k_role)

    # Warm verifier V1 sees honest cp2 BEFORE dishonest log appends cp2_replay (seq=2 again!) spending cp2:1
    j_warm = sv.FencedJournal(H("j-nb03-warm"), chain_scope=(NET, GEN))
    assert v.verify_log_checkpoint(cp2["env"], cp2["txid"], sv.ChainView(ch), journal=j_warm, is_head=True).verdict == "ADMIT"

    # Dishonest log mines cp_next spending (cp2, 1) with illegal repeated seq=2 (Mode 4b) & distinct checkpoint_state_id!
    dk = f"target:{H('artnb03')}|*"
    rev = make_rev(iss, k_role, log.log_id, dk, 1)
    cp2_evil = log.append_cp(25, k_role, batch_items=[(0x02, rev)], smt_updates={dk: sl.content_addr(rev)},
                             seq_override=2, txid_label="nb03-evil-seq2")
    assert cp2_evil["sid"] != cp2["sid"]

    fraud_m4b = {
        "type": "seallink-log-fraud/1", "network": NET, "genesis": GEN,
        "role": "notary", "log_id": log.log_id, "genesis_seal_outpoint": log.gen_op,
        "fraud_mode": "invalid_checkpoint_chain",
        "cp_prev": cp2["env"], "cp_prev_txid": cp2["txid"],
        "cp_next": cp2_evil["env"], "cp_next_txid": cp2_evil["txid"],
    }
    # Control (cold journal): ADMITS fraud proof and writes durable LOG_COMPROMISED closure!
    j_cold = sv.FencedJournal(H("j-nb03-cold"), chain_scope=(NET, GEN))
    r_cold = v.verify_log_fraud(fraud_m4b, sv.ChainView(ch), journal=j_cold)
    # Bug (warm journal holding max_seq=2): REFUSES LOG_COMPROMISED and writes ZERO closures!
    r_warm = v.verify_log_fraud(fraud_m4b, sv.ChainView(ch), journal=j_warm)
    print(f"  Control (cold journal): {r_cold.verdict}, closures={len(j_cold.closures)}")
    print(f"  Bug (warm journal max_seq=2): {r_warm.verdict}/{r_warm.refusal_code}, closures={len(j_warm.closures)} (STILL UNCLOSED!)")
    assert r_cold.verdict == "ADMIT" and len(j_cold.closures) == 1
    assert r_warm.verdict == "REFUSE" and r_warm.refusal_code == "LOG_COMPROMISED" and len(j_warm.closures) == 0


if __name__ == "__main__":
    test_h_s4_03()
    test_h_s4_04()
    test_h_s4_05_and_nb_s4_04()
    test_h_s4_07()
    test_h_s4_08()
    test_h_s4_10()
    test_nb_s4_03()
    print("\nALL PART 2 LOG TESTS PASSED!")

#!/usr/bin/env python3
"""PoC (logs slice): an HONEST operator that revokes and then reinstates the same credential inside ONE checkpoint
batch (both records validly signed, both committed in batch_root, SMT leaf = the newest record) can be killed by ANY
third party with an unsigned Mode 3 (`illegal_reversion`, absent-slot, adjacent) fraud proof -> durable LOG_COMPROMISED
closing 100% of the log's credentials (including unrelated ones).  The only normative basis is a parenthetical
"honest-log rule of at most one SMT state transition per denial key per checkpoint" inside the fraud-proof text
(SPEC-05 §6.4 item 2); no operator-side MUST exists, and the included-slot branch of the same Mode 3 tolerates the same
multi-transition behaviour (inconsistent).
"""
from __future__ import annotations

import argparse
import copy
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return sl.sha256(f"poc-logs-samebatch:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-logs-samebatch:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


fx = rm._base_invocation_fixture()
own, role, seal = kp("own"), kp("cred"), kp("seal")
own_pol = {"kind": "key", "pk": own["comp"]}
seal_pol = {"kind": "key", "pk": seal["comp"]}
reg = {"txid": h32("reg"), "vout": 0}
NAME = "id/poc-samebatch-univ"
pin = {"name": NAME, "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [role["xonly"]]}}


def build(tag: str, batches: list[dict]) -> dict:
    """batches[i] = {"entries": [(kind_byte, env)], "smt": {key: content_addr}}; returns chain + signed checkpoints."""
    chain = copy.deepcopy(fx["chain"])
    chain.setdefault("blocks", {})
    chain["names"][NAME] = sv.make_name_history(NAME, reg, own_pol, {"link": {"cred": role["xonly"]}}, first_height=749000, update_height=749100)
    fund, gen_tx = h32(f"{tag}-fund"), h32(f"{tag}-gen")
    chain["txs"][fund] = {"block_hash": h32(f"{tag}-bf"), "confirmed_height": 749140, "outputs": {"0": {"script_pubkey_hex": spk(own_pol)}}}
    chain["txs"][gen_tx] = {"block_hash": h32(f"{tag}-bg"), "confirmed_height": 749150, "inputs": [rm.make_policy_input(fund, 0, own_pol)],
                            "outputs": {"0": {"script_pubkey_hex": spk(seal_pol)}}}
    chain["blocks"][h32(f"{tag}-bf")] = 749140
    chain["blocks"][h32(f"{tag}-bg")] = 749150
    gen_op = {"txid": gen_tx, "vout": 0}
    log_id = sl.compute_log_id("main", GEN, "cred", NAME, reg, gen_op)
    out = {"chain": chain, "log_id": log_id, "gen_op": gen_op, "cps": [], "txids": [], "payloads": [], "proofs": [], "smts": []}
    prev_op, leaves, cum = gen_op, [], 0
    for i, b in enumerate(batches):
        seq = i + 1
        ents = [sl.log_entry_digest(k, sl.content_addr(e)) for k, e in b["entries"]]
        root, proofs = sl.build_log_batch_root(ents)
        cum += len(ents)
        p = {"batch_count": len(ents), "batch_root": root, "checkpoints_root": sl.rfc9162_mth(leaves).hex(), "cumulative_entries_count": cum,
             "denials_root": sl.smt_root(b["smt"]), "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin, "log_id": log_id,
             "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": prev_op, "role": "cred", "seq": seq,
             "terminal": False, "type": "seallink-log-checkpoint/1"}
        if seq >= 2:
            p["prev_checkpoint_id"] = sl.checkpoint_state_id(out["payloads"][-1])
        env = sl.sign_envelope(p, [role["sk"]])
        txid = h32(f"{tag}-cp{seq}")
        h = 749200 + 10 * seq
        chain["txs"][txid] = {"block_hash": h32(f"{tag}-b{seq}"), "confirmed_height": h, "inputs": [rm.make_policy_input(prev_op["txid"], prev_op["vout"], seal_pol)],
                              "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk(seal_pol)}}}
        chain["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = txid
        chain["blocks"][h32(f"{tag}-b{seq}")] = h
        leaves.append(sl.ckpt_leaf(seq, sl.checkpoint_state_id(p)))
        prev_op = {"txid": txid, "vout": 1}
        out["cps"].append(env); out["txids"].append(txid); out["payloads"].append(p); out["proofs"].append(proofs); out["smts"].append(b["smt"])
    out["leaves"] = leaves
    rm.sync_chain_tip(chain, height=749200 + 10 * len(batches) + 20, tip_hash=h32(f"{tag}-tip"))
    chain["blocks"][h32(f"{tag}-tip")] = chain["tip_height"]
    rm.normalize_chain_fixture(chain, wire_context={"cps": out["cps"]}, upgrade_witness_w=True, strip_bare_opreturn=True)
    return out


def cred(log_id: str, label: str) -> dict:
    p = {"claims": {"degree": "MSc", "label": label}, "credential_kind": "education/diploma", "genesis": GEN, "issued_at": 1795219000,
         "issuer": pin, "lifecycle": "log_tracked", "log_id": log_id, "network": "main", "not_before_height": 749100,
         "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}},
         "type": "seallink-credential/1"}
    return sl.sign_envelope(p, [role["sk"]])


def rec(kind: str, log_id: str, key: str, seq: int, prev: str | None, reason: str) -> dict:
    p = {"denial_key": key, "genesis": GEN, "issued_at": 1795219100 + seq, "issuer": pin, "log_id": log_id, "network": "main",
         "reason_code": reason, "role": "cred", "state_seq": seq,
         "type": "seallink-log-revocation/1" if kind == "rev" else "seallink-log-reinstatement/1"}
    if prev:
        p["prev_record_id"] = prev
    return sl.sign_envelope(p, [role["sk"]])


# log_id does not depend on contents -> precompute with a dry build of the genesis outpoint
LOG_ID = sl.compute_log_id("main", GEN, "cred", NAME, reg, {"txid": h32("A-gen"), "vout": 0})
c1 = cred(LOG_ID, "C1 (revoked by mistake, reinstated minutes later)")
c2 = cred(LOG_ID, "C2 (unrelated diploma)")
k1 = f"cred:{sl.object_id(c1['payload'])}|*"
k2 = f"cred:{sl.object_id(c2['payload'])}|*"
rev1 = rec("rev", LOG_ID, k1, 1, None, "mistaken-revocation")
rein2 = rec("rein", LOG_ID, k1, 2, sl.content_addr(rev1), "revocation-error-corrected")

# ---- Scenario A: honest operator, cp1 issues C1+C2; cp2 batch = {revoke(1), reinstate(2)} for C1 (same interval) ----
A = build("A", [
    {"entries": [(0x01, c1), (0x01, c2)], "smt": {}},
    {"entries": [(0x02, rev1), (0x03, rein2)], "smt": {k1: sl.content_addr(rein2)}},
])
assert A["log_id"] == LOG_ID


def lctx(o: dict, item: dict, key: str, item_idx: int = 0, head_idx: int = -1, state_record: dict | None = None) -> dict:
    hd = len(o["cps"]) - 1 if head_idx == -1 else head_idx
    e = sl.log_entry_digest(0x01, sl.content_addr(item))
    ctx = {"checkpoint": o["cps"][item_idx], "checkpoint_txid": o["txids"][item_idx], "head_checkpoint": o["cps"][hd],
           "head_checkpoint_txid": o["txids"][hd], "batch_proof": o["proofs"][item_idx][e], "smt_proof": sl.smt_prove(o["smts"][hd], key),
           "checkpoints_proof": sl.rfc9162_inclusion_proof(o["leaves"][:hd], item_idx)}
    if state_record is not None:
        ctx["state_record"] = state_record
    return ctx


V = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
j = sv.FencedJournal(h32("relying-party-journal"), chain_scope=("main", GEN))
chA = sv.ChainView(A["chain"])
r_c1 = V.verify_credential(c1, None, chA, journal=j, log_ctx=lctx(A, c1, k1, state_record=rein2))
r_c2 = V.verify_credential(c2, None, chA, journal=j, log_ctx=lctx(A, c2, k2))
print(f"[honest log] verify C1 (revoked+reinstated in cp2, allow_reinstatement=true) -> {(r_c1.verdict, r_c1.refusal_code)}")
print(f"[honest log] verify C2 (never revoked)                                         -> {(r_c2.verdict, r_c2.refusal_code)}")
# Also confirm the honest checkpoint chain verifies statefully cp1 -> cp2 without any closure
j_cp = sv.FencedJournal(h32("cp-journal"), chain_scope=("main", GEN))
ch1 = copy.deepcopy(A["chain"]); ch1["txs"][A["txids"][0]]["outputs"]["1"].pop("spent_by_txid", None); ch1["txs"].pop(A["txids"][1])
r_cp1 = V.verify_log_checkpoint(A["cps"][0], A["txids"][0], sv.ChainView(ch1), journal=j_cp)
r_cp2 = V.verify_log_checkpoint(A["cps"][1], A["txids"][1], chA, journal=j_cp)
print(f"[honest log] stateful checkpoint verification cp1 -> cp2                       -> {(r_cp1.verdict, r_cp2.verdict, r_cp2.refusal_code)}")

# ---- Anyone (no keys) builds an unsigned Mode 3 absent-slot fraud proof from public data ----
fraud = {"type": "seallink-log-fraud/1", "network": "main", "genesis": GEN, "role": "cred", "log_id": LOG_ID, "genesis_seal_outpoint": A["gen_op"],
         "fraud_mode": "illegal_reversion",
         "cp_a": A["cps"][0], "cp_a_txid": A["txids"][0], "smt_proof_a": sl.smt_prove(A["smts"][0], k1),
         "cp_b": A["cps"][1], "cp_b_txid": A["txids"][1], "smt_proof_b": sl.smt_prove(A["smts"][1], k1),
         "checkpoints_proof": sl.rfc9162_inclusion_proof(A["leaves"][:1], 0), "rec_b": rein2}
case = {"id": "poc-logs-samebatch", "runner": "log_fraud", "module": "core",
        "inputs": {"chain": A["chain"], "fraud": fraud, "journal": {"journal_id": h32("rp-j2"), "chain_scope": ["main", GEN]}}}
r_fraud_ci = bss.execute_security_case(copy.deepcopy(case))
print(f"[attack] bss.execute_security_case(log_fraud Mode 3 absent-slot on HONEST log) -> {r_fraud_ci}")
r_fraud = V.verify_log_fraud(fraud, chA, journal=j)
print(f"[attack] verify_log_fraud on the relying party's journal                       -> {(r_fraud.verdict, r_fraud.refusal_code, r_fraud.details.get('closure_cause'))}")
r_c1b = V.verify_credential(c1, None, chA, journal=j, log_ctx=lctx(A, c1, k1, state_record=rein2))
r_c2b = V.verify_credential(c2, None, chA, journal=j, log_ctx=lctx(A, c2, k2))
print(f"[after]  verify C1                                                              -> {(r_c1b.verdict, r_c1b.refusal_code)}")
print(f"[after]  verify C2 (unrelated, never revoked)                                   -> {(r_c2b.verdict, r_c2b.refusal_code)}")

# ---- Scenario B (consistency check): the SAME two-transitions-per-checkpoint behaviour on an INCLUDED slot is tolerated ----
rev3 = rec("rev", LOG_ID, k1, 3, sl.content_addr(rein2), "re-revoked")
LOG_ID_B = sl.compute_log_id("main", GEN, "cred", NAME, reg, {"txid": h32("B-gen"), "vout": 0})
c1b = cred(LOG_ID_B, "C1b")
k1b = f"cred:{sl.object_id(c1b['payload'])}|*"
rev1b = rec("rev", LOG_ID_B, k1b, 1, None, "r1")
rein2b = rec("rein", LOG_ID_B, k1b, 2, sl.content_addr(rev1b), "r2")
rev3b = rec("rev", LOG_ID_B, k1b, 3, sl.content_addr(rein2b), "r3")
B = build("B", [
    {"entries": [(0x01, c1b)], "smt": {}},
    {"entries": [(0x02, rev1b)], "smt": {k1b: sl.content_addr(rev1b)}},
    {"entries": [(0x03, rein2b), (0x02, rev3b)], "smt": {k1b: sl.content_addr(rev3b)}},   # two transitions in one checkpoint
])
fraud_b = {"type": "seallink-log-fraud/1", "network": "main", "genesis": GEN, "role": "cred", "log_id": LOG_ID_B, "genesis_seal_outpoint": B["gen_op"],
           "fraud_mode": "illegal_reversion",
           "cp_a": B["cps"][1], "cp_a_txid": B["txids"][1], "smt_proof_a": sl.smt_prove(B["smts"][1], k1b), "rec_a": rev1b,
           "cp_b": B["cps"][2], "cp_b_txid": B["txids"][2], "smt_proof_b": sl.smt_prove(B["smts"][2], k1b), "rec_b": rev3b,
           "checkpoints_proof": sl.rfc9162_inclusion_proof(B["leaves"][:2], 1)}
r_fraud_b = bss.execute_security_case({"id": "poc-logs-samebatch-b", "runner": "log_fraud", "module": "core",
                                       "inputs": {"chain": B["chain"], "fraud": fraud_b, "journal": {"journal_id": h32("rp-j3"), "chain_scope": ["main", GEN]}}})
print(f"[consistency] Mode 3 included-slot, same 2-transitions-in-one-checkpoint (1 -> 3)    -> {r_fraud_b}  (tolerated)")
# Control: identical fixture shape but cp3 performs a genuine rollback/substitution (state_seq 1 -> different state_seq-1 record)
LOG_ID_C = sl.compute_log_id("main", GEN, "cred", NAME, reg, {"txid": h32("C-gen"), "vout": 0})
c1c = cred(LOG_ID_C, "C1c")
k1c = f"cred:{sl.object_id(c1c['payload'])}|*"
rev1c = rec("rev", LOG_ID_C, k1c, 1, None, "r1")
rev1c_alt = rec("rev", LOG_ID_C, k1c, 1, None, "r1-substituted")
Cx = build("C", [
    {"entries": [(0x01, c1c)], "smt": {}},
    {"entries": [(0x02, rev1c)], "smt": {k1c: sl.content_addr(rev1c)}},
    {"entries": [(0x02, rev1c_alt)], "smt": {k1c: sl.content_addr(rev1c_alt)}},
])
fraud_c = {"type": "seallink-log-fraud/1", "network": "main", "genesis": GEN, "role": "cred", "log_id": LOG_ID_C, "genesis_seal_outpoint": Cx["gen_op"],
           "fraud_mode": "illegal_reversion",
           "cp_a": Cx["cps"][1], "cp_a_txid": Cx["txids"][1], "smt_proof_a": sl.smt_prove(Cx["smts"][1], k1c), "rec_a": rev1c,
           "cp_b": Cx["cps"][2], "cp_b_txid": Cx["txids"][2], "smt_proof_b": sl.smt_prove(Cx["smts"][2], k1c), "rec_b": rev1c_alt,
           "checkpoints_proof": sl.rfc9162_inclusion_proof(Cx["leaves"][:2], 1)}
r_fraud_c = bss.execute_security_case({"id": "poc-logs-samebatch-c", "runner": "log_fraud", "module": "core",
                                       "inputs": {"chain": Cx["chain"], "fraud": fraud_c, "journal": {"journal_id": h32("rp-j4"), "chain_scope": ["main", GEN]}}})
print(f"[control]     Mode 3 included-slot genuine substitution (same fixture shape)             -> {r_fraud_c}  (fixture/proof plumbing is valid)")

ok = (r_c1.verdict == "ADMIT" and r_c2.verdict == "ADMIT" and r_cp1.verdict == "ADMIT" and r_cp2.verdict == "ADMIT"
      and r_fraud_ci == ("ADMIT", None) and r_fraud.verdict == "ADMIT"
      and r_c1b.refusal_code == "LOG_COMPROMISED" and r_c2b.refusal_code == "LOG_COMPROMISED"
      and r_fraud_b == ("REFUSE", "CHAIN_FRAME_INVALID") and r_fraud_c == ("ADMIT", None))
print()
print("RESULT: CONFIRMED an honest same-checkpoint revoke->reinstate lets any third party write durable LOG_COMPROMISED "
      "for the whole log (unrelated credentials included), while the included-slot branch tolerates the same behaviour"
      if ok else "RESULT: NOT CONFIRMED")

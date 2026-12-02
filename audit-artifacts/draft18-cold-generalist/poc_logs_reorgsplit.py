#!/usr/bin/env python3
"""PoC (logs slice): a 1-block reorg + a re-signed checkpoint at the same seq (different batch) permanently splits
conforming verifiers: a stateful verifier that persisted the orphaned checkpoint (default operator_min_depth = 1) writes
durable LOG_COMPROMISED and refuses every credential forever, while cold verifiers (and stateful ones that never saw the
orphaned block) admit forever.  No portable evidence exists (Mode 1 removed; Modes 2/3/4 require active-chain
checkpoints), so the divergence can never be reconciled.  Typical trigger: operator software that rebuilds the pending
checkpoint from its queue after the original tx was reorged out (only fee-bumping RBF is constrained by a MUST, SPEC-05 §8).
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
    return sl.sha256(f"poc-logs-reorgsplit:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-logs-reorgsplit:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


fx = rm._base_invocation_fixture()
own, role, seal = kp("own"), kp("cred"), kp("seal")
own_pol = {"kind": "key", "pk": own["comp"]}
seal_pol = {"kind": "key", "pk": seal["comp"]}
reg = {"txid": h32("reg"), "vout": 0}
NAME = "id/poc-reorgsplit"
pin = {"name": NAME, "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [role["xonly"]]}}
base = copy.deepcopy(fx["chain"])
base.setdefault("blocks", {})
base["names"][NAME] = sv.make_name_history(NAME, reg, own_pol, {"link": {"cred": role["xonly"]}}, first_height=749000, update_height=749100)
fund, gen_tx = h32("fund"), h32("gen")
base["txs"][fund] = {"block_hash": h32("bf"), "confirmed_height": 749140, "outputs": {"0": {"script_pubkey_hex": spk(own_pol)}}}
base["txs"][gen_tx] = {"block_hash": h32("bg"), "confirmed_height": 749150, "inputs": [rm.make_policy_input(fund, 0, own_pol)], "outputs": {"0": {"script_pubkey_hex": spk(seal_pol)}}}
base["blocks"][h32("bf")] = 749140
base["blocks"][h32("bg")] = 749150
gen_op = {"txid": gen_tx, "vout": 0}
LID = sl.compute_log_id("main", GEN, "cred", NAME, reg, gen_op)


def cred(label: str) -> dict:
    p = {"claims": {"degree": "MSc", "label": label}, "credential_kind": "education/diploma", "genesis": GEN, "issued_at": 1795219000, "issuer": pin,
         "lifecycle": "log_tracked", "log_id": LID, "network": "main", "not_before_height": 749100,
         "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}},
         "type": "seallink-credential/1"}
    return sl.sign_envelope(p, [role["sk"]])


c1, c3 = cred("C1"), cred("C3 (late entry)")
e1, e3 = sl.log_entry_digest(0x01, sl.content_addr(c1)), sl.log_entry_digest(0x01, sl.content_addr(c3))
r1, pr1 = sl.build_log_batch_root([e1])
cp1_p = {"batch_count": 1, "batch_root": r1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT,
         "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin, "log_id": LID, "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1,
         "prev_log_outpoint": gen_op, "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}
cp1 = sl.sign_envelope(cp1_p, [role["sk"]])
tx1 = h32("cp1")
sid1 = sl.checkpoint_state_id(cp1_p)


def cp2_variant(batch: list[str], label: str) -> tuple[dict, dict, str]:
    r, pr = sl.build_log_batch_root(batch)
    p = {"batch_count": len(batch), "batch_root": r, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid1)]).hex(),
         "cumulative_entries_count": 1 + len(batch), "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin,
         "log_id": LID, "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1, "prev_checkpoint_id": sid1,
         "prev_log_outpoint": {"txid": tx1, "vout": 1}, "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1"}
    return sl.sign_envelope(p, [role["sk"]]), pr, h32(f"cp2-{label}")


cp2a, _, tx2a = cp2_variant([], "A")        # heartbeat checkpoint mined in block 749300 (later orphaned)
cp2b, pr2b, tx2b = cp2_variant([e3], "B")   # rebuilt after the reorg with one late entry, mined in the winning block


def chain_with(cp2: dict, tx2: str, blk: str, tip: int) -> dict:
    ch = copy.deepcopy(base)
    ch["txs"][tx1] = {"block_hash": h32("b749200"), "confirmed_height": 749200, "inputs": [rm.make_policy_input(gen_tx, 0, seal_pol)],
                      "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1)).hex(), "outputs": {"1": {"script_pubkey_hex": spk(seal_pol), "spent_by_txid": tx2}}}
    ch["txs"][gen_tx]["outputs"]["0"]["spent_by_txid"] = tx1
    ch["blocks"][h32("b749200")] = 749200
    ch["txs"][tx2] = {"block_hash": blk, "confirmed_height": 749300, "inputs": [rm.make_policy_input(tx1, 1, seal_pol)],
                      "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2)).hex(), "outputs": {"1": {"script_pubkey_hex": spk(seal_pol)}}}
    ch["blocks"][blk] = 749300
    rm.sync_chain_tip(ch, height=tip, tip_hash=h32(f"tip-{blk}-{tip}"))
    ch["blocks"][h32(f"tip-{blk}-{tip}")] = tip
    rm.normalize_chain_fixture(ch, wire_context={"cps": [cp1, cp2]}, upgrade_witness_w=True, strip_bare_opreturn=True,
                               preserve_blocks_integrity=True)
    return ch


chain_A = chain_with(cp2a, tx2a, h32("blk-A-749300"), 749300)   # tip = the block containing cp2a (depth 1)
chain_B = chain_with(cp2b, tx2b, h32("blk-B-749300"), 749301)   # competing branch won; cp2a's block is gone
assert h32("blk-A-749300") not in chain_B["blocks"]

V = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
jS = sv.FencedJournal(h32("stateful"), chain_scope=("main", GEN))
rS_a = V.verify_log_checkpoint(cp2a, tx2a, sv.ChainView(chain_A), journal=jS, prev_cp_env=cp1, prev_cp_txid=tx1)
print(f"[branch A, tip 749300] stateful verifier persists cp2a at depth 1                  -> {(rS_a.verdict, rS_a.refusal_code)} max_seq={jS.log_heads.get(LID, {}).get('max_seq')}")

lctx_c1 = {"checkpoint": cp1, "checkpoint_txid": tx1, "head_checkpoint": cp2b, "head_checkpoint_txid": tx2b, "batch_proof": pr1[e1],
           "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(c1['payload'])}|*"),
           "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sid1)], 0)}
rS = V.verify_credential(c1, None, sv.ChainView(chain_B), journal=jS, log_ctx=lctx_c1)
rS2 = V.verify_credential(c1, None, sv.ChainView(chain_B), journal=jS, log_ctx=lctx_c1)
print(f"[branch B wins] stateful verifier verifies C1 with head cp2b                     -> {(rS.verdict, rS.refusal_code)}; closures={len(jS.closures)}; retry -> {(rS2.verdict, rS2.refusal_code)}")
rC = bss.execute_security_case({"id": "poc-reorgsplit", "runner": "credential", "module": "core", "inputs": {"chain": chain_B, "credential": c1, "log_ctx": lctx_c1}})
jL = {"journal_id": h32("late-stateful"), "chain_scope": ["main", GEN]}
rL = bss.execute_security_case({"id": "poc-reorgsplit", "runner": "credential", "module": "core", "inputs": {"chain": chain_B, "credential": c1, "log_ctx": lctx_c1, "journal": jL}})
print(f"[branch B wins] cold verifier C1                                                  -> {rC}")
print(f"[branch B wins] stateful verifier that never saw branch A, C1                     -> {rL}")
# Portable evidence? Mode 4 needs cp_next on the active chain; the orphaned cp2a cannot be authenticated anywhere.
fraud = {"type": "seallink-log-fraud/1", "network": "main", "genesis": GEN, "role": "cred", "log_id": LID, "genesis_seal_outpoint": gen_op,
         "fraud_mode": "invalid_checkpoint_chain", "cp_next": cp2a, "cp_next_txid": tx2a, "cp_prev": cp1, "cp_prev_txid": tx1}
rF = bss.execute_security_case({"id": "poc-reorgsplit", "runner": "log_fraud", "module": "core", "inputs": {"chain": chain_B, "fraud": fraud}})
print(f"[branch B wins] best-effort portable proof built from orphaned cp2a (Mode 4)     -> {rF}")
ok = (rS_a.verdict == "ADMIT" and rS.refusal_code == "LOG_COMPROMISED" and rS2.refusal_code == "LOG_COMPROMISED"
      and rC == ("ADMIT", None) and rL == ("ADMIT", None) and rF[0] == "REFUSE")
print()
print("RESULT: CONFIRMED a depth-1 reorg plus a re-signed same-seq checkpoint yields a permanent, unreconcilable split "
      "(stateful LOG_COMPROMISED vs cold/late ADMIT) with no portable proof" if ok else "RESULT: NOT CONFIRMED")

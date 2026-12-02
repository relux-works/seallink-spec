#!/usr/bin/env python3
"""PoC (logs slice): an owner-authenticated 0x0b break that cuts off a compromised link.cred policy BEFORE a routine
handover makes the whole 0x14 lineage permanently unverifiable for cold verifiers, while stateful verifiers that saw the
terminal checkpoint before the 0x0b keep admitting -> permanent split-brain, and historical items with
h_anchor < h_c (which SPEC-05 §4.1.4 says "survive") are refused CRED_ISSUER_CLOSED by cold verifiers.

Timeline (honest issuer, link.cred key K1 silently stolen at h=750150):
  749100  name update: link.cred = K1
  750100  L0 seq=1 (signed K1) batch contains diploma C_old            (h_anchor = 750100 < h_c)
  750200  L0 seq=2 terminal handover (signed K1, operator unaware of theft)
  750250  owner OP_NAME_UPDATE: link.cred = K2 + 0x0b(role=cred, policy=K1, h_c=750150)
  750300  L1 seq=1 (signed K2) head; batch contains diploma C_new (signed K2)
Verifier A: stateful, verified the L0 terminal head at tip 750210 (before 0x0b), later verifies at tip 750320.
Verifier B: fresh/cold at tip 750320 (or stateful but first saw the L0 terminal after the 0x0b).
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
    return sl.sha256(f"poc-logs-0x0bsplit:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-logs-0x0bsplit:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


fx = rm._base_invocation_fixture()
own, k1, k2, seal = kp("own"), kp("cred-K1"), kp("cred-K2"), kp("seal")
own_pol = {"kind": "key", "pk": own["comp"]}
seal_pol = {"kind": "key", "pk": seal["comp"]}
reg = {"txid": h32("reg"), "vout": 0}
NAME = "id/poc-0x0b-issuer"
pin_k1 = {"name": NAME, "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k1["xonly"]]}}
pin_k2 = {"name": NAME, "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [k2["xonly"]]}}
H_L0_1, H_C, H_L0_T, H_0B, H_L1_1 = 750100, 750150, 750200, 750250, 750300

base = copy.deepcopy(fx["chain"])
base.setdefault("blocks", {})
base["names"][NAME] = sv.make_name_history(NAME, reg, own_pol, {"link": {"cred": k1["xonly"]}}, first_height=749000, update_height=749100)
fund = h32("fund")
gen_tx = h32("gen")
base["txs"][fund] = {"block_hash": h32("b-fund"), "confirmed_height": 749140, "outputs": {"0": {"script_pubkey_hex": spk(own_pol)}}}
base["txs"][gen_tx] = {"block_hash": h32("b-gen"), "confirmed_height": 749150, "inputs": [rm.make_policy_input(fund, 0, own_pol)],
                       "outputs": {"0": {"script_pubkey_hex": spk(seal_pol)}}}
base["blocks"][h32("b-fund")] = 749140
base["blocks"][h32("b-gen")] = 749150
gen_op = {"txid": gen_tx, "vout": 0}
L0 = sl.compute_log_id("main", GEN, "cred", NAME, reg, gen_op)


def cred(pin: dict, sk: bytes, log_id: str, label: str) -> dict:
    p = {"claims": {"degree": "MSc", "label": label}, "credential_kind": "education/diploma", "genesis": GEN, "issued_at": 1795219000,
         "issuer": pin, "lifecycle": "log_tracked", "log_id": log_id, "network": "main", "not_before_height": 749100,
         "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}},
         "type": "seallink-credential/1"}
    return sl.sign_envelope(p, [sk])


def add_tx(chain: dict, txid: str, prev_op: dict, commit: str, h: int, with_out1: bool) -> None:
    chain["txs"][txid] = {"block_hash": h32(f"b-{h}"), "confirmed_height": h, "inputs": [rm.make_policy_input(prev_op["txid"], prev_op["vout"], seal_pol)],
                          "opreturn_hex": sl.encode_opreturn(0x14, commit).hex(),
                          "outputs": ({"1": {"script_pubkey_hex": spk(seal_pol)}} if with_out1 else {})}
    chain["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = txid
    chain["blocks"][h32(f"b-{h}")] = h


# --- L0 seq=1 (K1) containing C_old ---
c_old = cred(pin_k1, k1["sk"], L0, "C_old (anchored before h_c)")
e_old = sl.log_entry_digest(0x01, sl.content_addr(c_old))
b0_root, b0_pr = sl.build_log_batch_root([e_old])
l0c1_p = {"batch_count": 1, "batch_root": b0_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1,
          "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin_k1, "log_id": L0,
          "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": gen_op, "role": "cred", "seq": 1,
          "terminal": False, "type": "seallink-log-checkpoint/1"}
l0c1 = sl.sign_envelope(l0c1_p, [k1["sk"]])
tx_l0c1 = h32("tx-l0c1")
# --- L0 seq=2 terminal handover (K1) ---
l0t_p = {"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sl.checkpoint_state_id(l0c1_p))]).hex(),
         "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op,
         "handover_next_policy": seal_pol, "handover_next_vout": 1, "issuer": pin_k1, "log_id": L0, "network": "main",
         "prev_checkpoint_id": sl.checkpoint_state_id(l0c1_p), "prev_log_outpoint": {"txid": tx_l0c1, "vout": 1}, "role": "cred",
         "seq": 2, "terminal": True, "type": "seallink-log-checkpoint/1"}
l0t = sl.sign_envelope(l0t_p, [k1["sk"]])
tx_l0t = h32("tx-l0t")
# --- L1 seq=1 (K2) head with C_new ---
l1_gen = {"txid": tx_l0t, "vout": 1}
L1 = sl.compute_log_id("main", GEN, "cred", NAME, reg, l1_gen, predecessor_log_id=L0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT)
c_new = cred(pin_k2, k2["sk"], L1, "C_new (issued under fresh K2)")
e_new = sl.log_entry_digest(0x01, sl.content_addr(c_new))
b1_root, b1_pr = sl.build_log_batch_root([e_new])
l1c1_p = {"batch_count": 1, "batch_root": b1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 1,
          "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": l1_gen, "issuer": pin_k2, "log_id": L1, "network": "main",
          "next_log_policy": seal_pol, "next_log_vout": 1, "predecessor_log_id": L0, "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT,
          "prev_log_outpoint": l1_gen, "role": "cred", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1"}
l1c1 = sl.sign_envelope(l1c1_p, [k2["sk"]])
tx_l1c1 = h32("tx-l1c1")

ctx = {"cps": [l0c1, l0t, l1c1], "creds": [c_old, c_new]}
# chain_pre: tip 750210, L0 terminal is the live head, no 0x0b yet
chain_pre = copy.deepcopy(base)
add_tx(chain_pre, tx_l0c1, gen_op, sl.content_addr(l0c1), H_L0_1, True)
add_tx(chain_pre, tx_l0t, {"txid": tx_l0c1, "vout": 1}, sl.content_addr(l0t), H_L0_T, True)
chain_post = copy.deepcopy(chain_pre)
rm.sync_chain_tip(chain_pre, height=H_L0_T + 10, tip_hash=h32("tip-pre"))
chain_pre["blocks"][h32("tip-pre")] = H_L0_T + 10
rm.normalize_chain_fixture(chain_pre, wire_context=ctx, upgrade_witness_w=True, strip_bare_opreturn=True)

# chain_post: owner rotates link.cred K1 -> K2 and publishes 0x0b(K1, h_c=750150); L1 starts under K2
upds = chain_post["names"][NAME]["updates"]
prev_u = upds[-1]
brk = {"compromised_policy": {"m": 1, "pks": [k1["xonly"]]}, "genesis": GEN, "h_c": H_C,
       "issuer": {"name": NAME, "registration": reg}, "name_input": {"txid": prev_u["txid"], "vout": prev_u["vout"]},
       "role": "cred", "type": "seallink-credential-break/1"}
upds.append({"block_hash": h32(f"b-{H_0B}"), "confirmed_height": H_0B, "op": "NAME_UPDATE",
             "opreturn_hex": sl.encode_opreturn(0x0B, sl.signing_digest(brk).hex(), h_c=H_C).hex(),
             "output_script_hex": sl.encode_name_output("NAME_UPDATE", bytes.fromhex(spk(own_pol)), name=NAME.encode(), value=sl.jcs_encode({"link": {"cred": k2["xonly"]}})).hex(),
             "owner_policy": own_pol, "prev_input": {"sighash_bytes": [1], "txid": prev_u["txid"], "vout": prev_u["vout"], "witness_policy": own_pol},
             "txid": h32("upd-0x0b"), "vout": 0})
chain_post["blocks"][h32(f"b-{H_0B}")] = H_0B
add_tx(chain_post, tx_l1c1, l1_gen, sl.content_addr(l1c1), H_L1_1, True)
rm.sync_chain_tip(chain_post, height=H_L1_1 + 20, tip_hash=h32("tip-post"))
chain_post["blocks"][h32("tip-post")] = H_L1_1 + 20
rm.normalize_chain_fixture(chain_post, wire_context=ctx, upgrade_witness_w=True, strip_bare_opreturn=True)


def V() -> sv.Tier1Verifier:
    return sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)


k_old = f"cred:{sl.object_id(c_old['payload'])}|*"
k_new = f"cred:{sl.object_id(c_new['payload'])}|*"
lctx_old = {"checkpoint": l0c1, "checkpoint_txid": tx_l0c1, "head_checkpoint": l1c1, "head_checkpoint_txid": tx_l1c1,
            "batch_proof": b0_pr[e_old], "smt_proof": sl.smt_prove({}, k_old),
            "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sl.checkpoint_state_id(l0c1_p))], 0)}
lctx_new = {"checkpoint": l1c1, "checkpoint_txid": tx_l1c1, "batch_proof": b1_pr[e_new], "smt_proof": sl.smt_prove({}, k_new)}
pc = [{"checkpoint": l0t, "checkpoint_txid": tx_l0t}]

# Sanity: before the 0x0b, a cold verifier can verify C_old with L0's terminal as head (vout1 unspent)
pre_old = bss.execute_security_case({"id": "x", "runner": "credential", "module": "core", "inputs": {
    "chain": chain_pre, "credential": c_old,
    "log_ctx": {**lctx_old, "head_checkpoint": l0t, "head_checkpoint_txid": tx_l0t}}})
print(f"[pre-0x0b, tip {H_L0_T + 10}] cold verify C_old (head = L0 terminal)                 -> {pre_old}")

# Verifier A: stateful, observed the L0 terminal head at tip 750210 (before 0x0b)
jA = sv.FencedJournal(h32("jA"), chain_scope=("main", GEN))
vA = V()
rA0 = vA.verify_log_checkpoint(l0t, tx_l0t, sv.ChainView(chain_pre), journal=jA, is_head=True)
print(f"[pre-0x0b] Verifier A persists L0 terminal log-head                                 -> {(rA0.verdict, rA0.refusal_code)}")
rA_old = vA.verify_credential(c_old, None, sv.ChainView(chain_post), journal=jA, log_ctx=lctx_old)
rA_new = vA.verify_credential(c_new, None, sv.ChainView(chain_post), journal=jA, log_ctx=lctx_new)
print(f"[post-0x0b, tip {H_L1_1 + 20}] Verifier A (stateful) C_old (h_anchor {H_L0_1} < h_c {H_C})     -> {(rA_old.verdict, rA_old.refusal_code)}")
print(f"[post-0x0b] Verifier A (stateful) C_new (K2, after rotation)                          -> {(rA_new.verdict, rA_new.refusal_code)}")

# Verifier B: fresh (cold) at the same tip, same evidence + predecessor_chain
rB_old = bss.execute_security_case({"id": "x", "runner": "credential", "module": "core", "inputs": {
    "chain": chain_post, "credential": c_old, "log_ctx": {**lctx_old, "predecessor_chain": pc}}})
rB_new = bss.execute_security_case({"id": "x", "runner": "credential", "module": "core", "inputs": {
    "chain": chain_post, "credential": c_new, "log_ctx": {**lctx_new, "predecessor_chain": pc}}})
print(f"[post-0x0b] Verifier B (cold) C_old (h_anchor {H_L0_1} < h_c {H_C})                    -> {rB_old}")
print(f"[post-0x0b] Verifier B (cold) C_new (K2, after rotation)                              -> {rB_new}")
# Verifier B with a journal (stateful, but first saw the lineage after the 0x0b): same refusal, plus durable closure
jB = sv.FencedJournal(h32("jB"), chain_scope=("main", GEN))
rB_cp = V().verify_log_checkpoint(l1c1, tx_l1c1, sv.ChainView(chain_post), journal=jB, predecessor_chain=pc)
print(f"[post-0x0b] Verifier B' (stateful, late) verify L1 head checkpoint                    -> {(rB_cp.verdict, rB_cp.refusal_code)}; closures written={len(jB.closures)}")
# No other head is possible for C_old: L0 terminal's vout1 is spent by matured L1 seq=1
rB_old_l0head = bss.execute_security_case({"id": "x", "runner": "credential", "module": "core", "inputs": {
    "chain": chain_post, "credential": c_old, "log_ctx": {**lctx_old, "head_checkpoint": l0t, "head_checkpoint_txid": tx_l0t}}})
print(f"[post-0x0b] Verifier B (cold) C_old using L0 terminal as head instead                  -> {rB_old_l0head}")

ok = (pre_old == ("ADMIT", None) and rA0.verdict == "ADMIT" and rA_old.verdict == "ADMIT" and rA_new.verdict == "ADMIT"
      and rB_old == ("REFUSE", "CRED_ISSUER_CLOSED") and rB_new == ("REFUSE", "CRED_ISSUER_CLOSED")
      and rB_cp.verdict == "REFUSE" and rB_old_l0head[0] == "REFUSE")
print()
print("RESULT: CONFIRMED 0x0b with h_c before a handover splits conforming verifiers permanently (stateful ADMIT vs cold "
      "CRED_ISSUER_CLOSED) and kills items with h_anchor < h_c for every new verifier" if ok else "RESULT: NOT CONFIRMED")

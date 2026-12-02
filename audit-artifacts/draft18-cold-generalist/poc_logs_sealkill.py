#!/usr/bin/env python3
"""PoC (logs slice): whoever holds (or steals, or mis-spends) the single `log_seal` ECDSA key can retroactively and
permanently disable EVERY item ever issued in a 0x14 log, for every verifier (cold or stateful), by spending the current
head's vout 1 with any non-0x14 transaction (or with a 0x14 tx committing to garbage).  No owner-authenticated recovery
exists: 0x0b only covers roles cred/notary/grant/release, a handover/EOL needs that same spent output, and the
link.<role> key / name_owner cannot re-anchor the existing items.
"""
from __future__ import annotations

import argparse
import copy
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=str(__import__("pathlib").Path(__file__).resolve().parents[2]))
a = ap.parse_args()
sys.path.insert(0, a.repo + "/tools")
import json  # noqa: E402

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def h32(label: str) -> str:
    return sl.sha256(f"poc-logs-sealkill:{label}".encode()).hex()


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(f"poc-logs-sealkill:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


fx = rm._base_invocation_fixture()
own, role, seal, thief = kp("own"), kp("cred"), kp("log-seal"), kp("thief-dest")
own_pol = {"kind": "key", "pk": own["comp"]}
seal_pol = {"kind": "key", "pk": seal["comp"]}
thief_pol = {"kind": "key", "pk": thief["comp"]}
reg = {"txid": h32("reg"), "vout": 0}
NAME = "id/poc-sealkill-univ"
pin = {"name": NAME, "owner_policy": own_pol, "registration": reg, "role_policy": {"m": 1, "pks": [role["xonly"]]}}

chain = copy.deepcopy(fx["chain"])
chain.setdefault("blocks", {})
chain["names"][NAME] = sv.make_name_history(NAME, reg, own_pol, {"link": {"cred": role["xonly"]}}, first_height=749000, update_height=749100)
fund, gen_tx = h32("fund"), h32("gen")
chain["txs"][fund] = {"block_hash": h32("bf"), "confirmed_height": 749140, "outputs": {"0": {"script_pubkey_hex": spk(own_pol)}}}
chain["txs"][gen_tx] = {"block_hash": h32("bg"), "confirmed_height": 749150, "inputs": [rm.make_policy_input(fund, 0, own_pol)],
                        "outputs": {"0": {"script_pubkey_hex": spk(seal_pol)}}}
chain["blocks"][h32("bf")] = 749140
chain["blocks"][h32("bg")] = 749150
gen_op = {"txid": gen_tx, "vout": 0}
LOG_ID = sl.compute_log_id("main", GEN, "cred", NAME, reg, gen_op)

creds = []
for i in range(3):
    p = {"claims": {"degree": "MSc", "n": i}, "credential_kind": "education/diploma", "genesis": GEN, "issued_at": 1795219000, "issuer": pin,
         "lifecycle": "log_tracked", "log_id": LOG_ID, "network": "main", "not_before_height": 749100,
         "subject": {"mode": "name", "name_pin": {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}},
         "type": "seallink-credential/1"}
    creds.append(sl.sign_envelope(p, [role["sk"]]))
ents = [sl.log_entry_digest(0x01, sl.content_addr(c)) for c in creds]
root1, pr1 = sl.build_log_batch_root(ents)
cp1_p = {"batch_count": 3, "batch_root": root1, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT, "cumulative_entries_count": 3,
         "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin, "log_id": LOG_ID, "network": "main",
         "next_log_policy": seal_pol, "next_log_vout": 1, "prev_log_outpoint": gen_op, "role": "cred", "seq": 1, "terminal": False,
         "type": "seallink-log-checkpoint/1"}
cp1 = sl.sign_envelope(cp1_p, [role["sk"]])
cp1_tx = h32("cp1")
cp2_p = {"batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sl.checkpoint_state_id(cp1_p))]).hex(),
         "cumulative_entries_count": 3, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": pin,
         "log_id": LOG_ID, "network": "main", "next_log_policy": seal_pol, "next_log_vout": 1, "prev_checkpoint_id": sl.checkpoint_state_id(cp1_p),
         "prev_log_outpoint": {"txid": cp1_tx, "vout": 1}, "role": "cred", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1"}
cp2 = sl.sign_envelope(cp2_p, [role["sk"]])
cp2_tx = h32("cp2")
for txid, prev, env, h in ((cp1_tx, gen_op, cp1, 749200), (cp2_tx, {"txid": cp1_tx, "vout": 1}, cp2, 749300)):
    chain["txs"][txid] = {"block_hash": h32(f"b{h}"), "confirmed_height": h, "inputs": [rm.make_policy_input(prev["txid"], prev["vout"], seal_pol)],
                          "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(), "outputs": {"1": {"script_pubkey_hex": spk(seal_pol)}}}
    chain["txs"][prev["txid"]]["outputs"][str(prev["vout"])]["spent_by_txid"] = txid
    chain["blocks"][h32(f"b{h}")] = h
rm.sync_chain_tip(chain, height=749400, tip_hash=h32("tip"))
chain["blocks"][h32("tip")] = 749400
ctx = {"cps": [cp1, cp2], "creds": creds}
healthy = copy.deepcopy(chain)
rm.normalize_chain_fixture(healthy, wire_context=ctx, upgrade_witness_w=True, strip_bare_opreturn=True)


def lctx(i: int, head_env: dict, head_tx: str) -> dict:
    return {"checkpoint": cp1, "checkpoint_txid": cp1_tx, "head_checkpoint": head_env, "head_checkpoint_txid": head_tx,
            "batch_proof": pr1[ents[i]], "smt_proof": sl.smt_prove({}, f"cred:{sl.object_id(creds[i]['payload'])}|*"),
            "checkpoints_proof": sl.rfc9162_inclusion_proof([sl.ckpt_leaf(1, sl.checkpoint_state_id(cp1_p))], 0)}


def cred_case(ch: dict, i: int, head_env: dict, head_tx: str, **extra) -> tuple:
    inp = {"chain": ch, "credential": creds[i], "log_ctx": lctx(i, head_env, head_tx)}
    inp.update(extra)
    return bss.execute_security_case({"id": "poc-sealkill", "runner": "credential", "module": "core", "inputs": inp})


before = [cred_case(healthy, i, cp2, cp2_tx) for i in range(3)]
print(f"[healthy log, tip 749400] cold verify 3 historical diplomas                       -> {before}")


def kill(variant: str) -> dict:
    ch = copy.deepcopy(chain)
    kill_tx = h32(f"kill-{variant}")
    tx = {"block_hash": h32("bk"), "confirmed_height": 749350, "inputs": [rm.make_policy_input(cp2_tx, 1, seal_pol)],
          "outputs": {"0": {"script_pubkey_hex": spk(thief_pol)}}}
    if variant == "garbage-0x14":
        tx["opreturn_hex"] = sl.encode_opreturn(0x14, h32("random-commitment")).hex()
        tx["outputs"] = {"1": {"script_pubkey_hex": spk(thief_pol)}}
    ch["txs"][kill_tx] = tx
    ch["txs"][cp2_tx]["outputs"]["1"]["spent_by_txid"] = kill_tx
    ch["blocks"][h32("bk")] = 749350
    rm.normalize_chain_fixture(ch, wire_context=ctx, upgrade_witness_w=True, strip_bare_opreturn=True)
    return ch


ok = all(r == ("ADMIT", None) for r in before)
for variant in ("plain-spend", "garbage-0x14"):
    ch_k = kill(variant)
    cold = [cred_case(ch_k, i, cp2, cp2_tx) for i in range(3)]
    cold_cp1_head = cred_case(ch_k, 0, cp1, cp1_tx)
    print(f"[log_seal spent by thief: {variant:12s}] cold verify 3 diplomas (head=cp2)            -> {cold}")
    print(f"[log_seal spent by thief: {variant:12s}] cold verify diploma 0 with older head cp1    -> {cold_cp1_head}")
    # stateful verifier that tracked the log (log-head = cp2 persisted while healthy)
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal(h32(f"j-{variant}"), chain_scope=("main", GEN))
    r_h2 = v.verify_log_checkpoint(cp2, cp2_tx, sv.ChainView(healthy), journal=j)   # persisted while the log was healthy
    st = [v.verify_credential(creds[i], None, sv.ChainView(ch_k), journal=j, log_ctx=lctx(i, cp2, cp2_tx)) for i in range(3)]
    print(f"[log_seal spent by thief: {variant:12s}] stateful verifier (log-head persisted={r_h2.verdict}) -> {[(r.verdict, r.refusal_code) for r in st]}")
    ok = ok and all(r == ("REFUSE", "CHAIN_FRAME_INVALID") for r in cold) and cold_cp1_head[0] == "REFUSE" \
        and r_h2.verdict == "ADMIT" and all(r.verdict == "REFUSE" for r in st)

# Recovery attempts available to the honest owner: none (0x0b role enum excludes log_seal; any EOL/handover must spend the gone output)
reg_0b = [x for x in json.load(open(a.repo + "/registry/opreturn-actions.json"))["actions"] if x["code"] == "0x0b"][0]
cb_roles = json.load(open(a.repo + "/schemas/credential.schema.json"))["$defs"]["CredentialBreak"]
print(f"0x0b description: {reg_0b['description']}")
print(f"CredentialBreak role enum: {json.dumps(cb_roles)[:400]}")
print()
print("RESULT: CONFIRMED a single log_seal key spend of the head's vout 1 permanently disables every historical item of the "
      "log for cold and stateful verifiers with no owner-authenticated recovery path" if ok else "RESULT: NOT CONFIRMED")

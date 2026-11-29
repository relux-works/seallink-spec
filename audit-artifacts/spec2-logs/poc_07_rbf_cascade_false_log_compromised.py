#!/usr/bin/env python3
"""F-06 (LOW): honest RBF of an OLDER checkpoint tx (T_{k-2}) + a reorg that orphans the journaled head
makes `verify_log_checkpoint` durably write a FALSE LOG_COMPROMISED for an honest operator.

Claim proven: `checkpoint_state_id` excludes only `prev_log_outpoint` (tools/seallink_ref.py:148-151), but the
payload also commits `prev_checkpoint_id = object_id(cp_{k-1}.payload)` and `checkpoints_root` (C_{k-2} is
built on that object_id). When the winning fork carries an RBF variant T1' of T1 (cp1 unchanged, so cp1's own
state id is preserved exactly as SPEC-05 §8 asks), the operator must re-sign cp2' (new prev_log_outpoint) and
therefore cp3' (new prev_checkpoint_id and checkpoints_root): every semantic field (seq, batch, denials,
counts) is identical, yet `checkpoint_state_id(cp3') != journal.checkpoint_state_id(cp3)` and L6807-6814 writes
LOG_COMPROMISED -- even though the journaled head is detected as orphaned (`ex_head_orphaned_j`).
SPEC-05 §6 item 2 only promises no false closure for RBF of T_{seq-1}.

Controls:
  * RBF of T_{seq-1} only (the spec-covered case) re-anchors cleanly: head updated, no closure;
  * a re-anchored cp3' that DROPS the revocation (different denials_root) still gets LOG_COMPROMISED, before
    and after the proposed fix (`_fixes.py` F-06: when the journaled head is orphaned, a same-seq checkpoint
    with unchanged denials_root/terminal is a re-anchor, not equivocation; journal format unchanged);
  * under the fix the cascade case re-anchors cleanly and the log_checkpoint + log_fraud vectors still match.
Limitation: requires a reorg at least `required_depth` deep that also covers T_{k-2}; with the conformance
default operator_min_depth = 1 and chained checkpoint txs in one block this is a 1-block reorg.
"""
from __future__ import annotations

import copy
import json
import os

from _common import (
    REPO, banner, bd11, chain_view, check, finish, h32, log_closed, mk_journal, mk_verifier,
    res_tuple, sl, spk_hex, sv,
)

banner("F-06: RBF of T_{k-2} + reorg => false durable LOG_COMPROMISED for an honest operator")

eco = bd11._build_log_ecosystem("s2l-p07", role="cred", with_4_checkpoints=True)
sk = eco["iss_role"]["sk"]
log_id = eco["log_id"]
seal_spk = spk_hex(eco["seal_pol"])


def orphan_and_rebuild(rbf_t1: bool, drop_revocation: bool = False) -> tuple[dict, dict, str]:
    """Active chain after a reorg that orphans cp1_tx? (iff rbf_t1), cp2_tx, cp3_tx and confirms re-anchored copies."""
    ch = copy.deepcopy(eco["chain_at_cp3"])
    for t in (eco["cp2_tx"], eco["cp3_tx"]) + ((eco["cp1_tx"],) if rbf_t1 else ()):
        ch["txs"].pop(t)
    t1 = h32("p07-T1-rbf") if rbf_t1 else eco["cp1_tx"]
    t2, t3 = h32(f"p07-T2-{rbf_t1}"), h32(f"p07-T3-{rbf_t1}")
    if rbf_t1:  # RBF variant of T1: same OP_RETURN commitment (cp1 envelope unchanged), different txid
        ch["txs"][eco["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = t1
        ch["txs"][t1] = {"block_hash": h32("p07-blk-T1"), "confirmed_height": 749200, "inputs": [sv.make_segwit_input(eco["gen_op"]["txid"], 0)],
                         "opreturn_hex": sl.encode_opreturn(0x14, eco["cp1_ca"]).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk}}}
    ch["txs"][t1]["outputs"]["1"]["spent_by_txid"] = t2
    cp2_p = copy.deepcopy(eco["cp2_env"]["payload"])
    cp2_p["prev_log_outpoint"] = {"txid": t1, "vout": 1}
    cp2_env = sl.sign_envelope(cp2_p, [sk])
    cp2_oid = sl.object_id(cp2_p)
    cp3_p = copy.deepcopy(eco["cp3_env"]["payload"])
    cp3_p.update({"prev_checkpoint_id": cp2_oid, "prev_log_outpoint": {"txid": t2, "vout": 1},
                  "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, eco["cp1_oid"]), sl.ckpt_leaf(2, cp2_oid)]).hex()})
    if drop_revocation:
        cp3_p["denials_root"] = sl.SMT_EMPTY_ROOT
    cp3_env = sl.sign_envelope(cp3_p, [sk])
    ch["txs"][t2] = {"block_hash": h32(f"p07-blk-T2-{rbf_t1}"), "confirmed_height": 749990, "inputs": [sv.make_segwit_input(t1, 1)],
                     "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk, "spent_by_txid": t3}}}
    ch["txs"][t3] = {"block_hash": h32(f"p07-blk-T3-{rbf_t1}"), "confirmed_height": 749994, "inputs": [sv.make_segwit_input(t2, 1)],
                     "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3_env)).hex(), "outputs": {"1": {"script_pubkey_hex": seal_spk}}}
    return ch, cp3_env, t3


def scenario(rbf_t1: bool, v, drop_revocation: bool = False) -> tuple[tuple, bool, bool]:
    j = mk_journal(f"p07-{rbf_t1}-{drop_revocation}")
    r0 = res_tuple(v.verify_log_checkpoint(eco["cp3_env"], eco["cp3_tx"], chain_view(eco["chain_at_cp3"]), journal=j))
    assert r0 == ("ADMIT", None), r0
    ch, cp3n, t3 = orphan_and_rebuild(rbf_t1, drop_revocation)
    same_sem = {k: v_ for k, v_ in cp3n["payload"].items() if k not in ("prev_log_outpoint", "prev_checkpoint_id", "checkpoints_root")} == \
        {k: v_ for k, v_ in eco["cp3_env"]["payload"].items() if k not in ("prev_log_outpoint", "prev_checkpoint_id", "checkpoints_root")}
    assert same_sem != drop_revocation
    r = res_tuple(v.verify_log_checkpoint(cp3n, t3, chain_view(ch), journal=j))
    return r, log_closed(j, log_id, "cred"), (j.log_heads.get(log_id) or {}).get("checkpoint_txid") == t3


v = mk_verifier()
print("\n[control] spec-covered case: RBF of T_{seq-1} only (cp3 re-anchored with a new prev_log_outpoint)")
r, closed, moved = scenario(False, v)
check("re-anchored cp3 admitted", r, ("ADMIT", None))
check("no closure", closed, False)
check("journal head moved to the re-anchored tx", moved, True)

print("\n[EXPLOIT] honest RBF of T_{k-2} (T1) resurrected by the reorg; cp2', cp3' re-signed, semantics identical")
r, closed, moved = scenario(True, v)
check("re-anchored honest cp3' refused", r, ("REFUSE", "LOG_COMPROMISED"), exploit=True)
check("durable LOG_COMPROMISED written for the honest log", closed, True, exploit=True)

print("\n[control] re-anchored cp3' that DROPS the revocation is still LOG_COMPROMISED")
r, closed, _ = scenario(True, mk_verifier(), drop_revocation=True)
check("reorg used to drop a revocation => refused", r, ("REFUSE", "LOG_COMPROMISED"))
check("reorg used to drop a revocation => closure", closed, True)

print("\n[proposed fix _fixes.py F-06, applied in-process now]")
import _fixes  # noqa: E402

_fixes.apply_fixes()
r, closed, moved = scenario(True, mk_verifier())
check("fixed: re-anchored honest cp3' admitted", r, ("ADMIT", None))
check("fixed: no closure", closed, False)
check("fixed: journal head moved to the re-anchored tx", moved, True)
r, closed, _ = scenario(True, mk_verifier(), drop_revocation=True)
check("fixed: revocation-dropping re-anchor still LOG_COMPROMISED", (r, closed), (("REFUSE", "LOG_COMPROMISED"), True))
import build_security_suite as bss  # noqa: E402

cases = [c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"] if c["runner"] in ("log_checkpoint", "log_fraud")]
bad = [c["id"] for c in cases if tuple(bss.execute_security_case(c)) != (c["expected_verdict"], c.get("expected_refusal"))]
check(f"fixed: all {len(cases)} log_checkpoint/log_fraud vectors still match", bad, [])

finish("poc_07_rbf_cascade_false_log_compromised")

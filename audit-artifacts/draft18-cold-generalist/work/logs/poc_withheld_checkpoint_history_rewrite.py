#!/usr/bin/env python3
"""PoC (domain: 0x14 fraud proofs / stateful log-head): a log operator withholds the payload
of ONE intermediate checkpoint, rewrites checkpoints_root history in the next published
checkpoint, and silently deletes a revocation. No seallink-log-fraud/1 mode can prove it and
a stateful verifier that had already seen the revocation accepts the jump and re-admits the item.

Why: Mode 2/3 need cp_a linked into cp_b.checkpoints_root by an RFC 9162 checkpoints_proof
(schema: checkpoints_proof REQUIRED when cp_a present without predecessor_chain); Mode 4 needs the
payload of the immediately spent predecessor (cp_next.prev_log_outpoint == (cp_prev_txid, 1)).
After a withheld checkpoint the operator controls the only history commitment, while the
UTXO spine (which does prove ancestry on chain) is not accepted as ancestry evidence.
Stateful verifiers verify ex_head inclusion only for ORPHANED heads ("reorg jump"); a plain
jump seq > max_seq + 1 is admitted through the seal walk alone.

Log (notary, one key): cp1 batches act X; cp2 batches rev(X) and SMT {X -> rev} (honest);
cp3 is anchored on chain but its payload is WITHHELD; cp4 has SMT {} (X deleted) and
checkpoints_root = MTH[C(cp1), C_fake(seq 2), C(cp3)] (real cp2 leaf replaced).
Control: same deletion with honest history (cp4 root includes the real cp2) -> Mode 3 (3a) ADMIT.
"""
from __future__ import annotations

import copy
import os
import re
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))

import build_draft11_suite as bd11  # noqa: E402
import build_refusal_matrix as rm  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GEN = rm.GENESIS_MAIN


def _h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def _spk(pol: dict) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def build(label: str, rewrite_history: bool) -> dict:
    eco = bd11._build_log_ecosystem(label, role="notary")
    sk, seal_pol, gen_op, lid, dk = eco["iss_role"]["sk"], eco["seal_pol"], eco["gen_op"], eco["log_id"], eco["denial_key"]
    cp1, cp1_p, t1 = eco["cp1_env"], eco["cp1_env"]["payload"], eco["cp1_tx"]
    rev = eco["rev1_env"]
    common = {"genesis": GEN, "genesis_seal_outpoint": gen_op, "issuer": cp1_p["issuer"], "log_id": lid, "network": "main",
              "next_log_policy": seal_pol, "next_log_vout": 1, "role": "notary", "terminal": False, "type": "seallink-log-checkpoint/1"}
    t2, t3, t4 = _h32(f"{label}-t2"), _h32(f"{label}-t3"), _h32(f"{label}-t4")
    e_rev = sl.log_entry_digest(0x02, sl.content_addr(rev))
    b2_root, b2_proofs = sl.build_log_batch_root([e_rev])
    kv2 = {dk: sl.content_addr(rev)}
    c0 = sl.ckpt_leaf(1, sl.checkpoint_state_id(cp1_p))
    cp2_p = dict(common, batch_count=1, batch_root=b2_root, checkpoints_root=sl.rfc9162_mth([c0]).hex(), cumulative_entries_count=2,
                 denials_root=sl.smt_root(kv2), prev_checkpoint_id=sl.checkpoint_state_id(cp1_p), prev_log_outpoint={"txid": t1, "vout": 1}, seq=2)
    cp2 = sl.sign_envelope(cp2_p, [sk])
    c1 = sl.ckpt_leaf(2, sl.checkpoint_state_id(cp2_p))
    c1_fake = sl.ckpt_leaf(2, _h32(f"{label}-fabricated-cp2-state"))
    hist_for_cp3 = [c0, c1_fake] if rewrite_history else [c0, c1]
    cp3_p = dict(common, batch_count=0, batch_root=sl.EMPTY_BATCH_ROOT, checkpoints_root=sl.rfc9162_mth(hist_for_cp3).hex(),
                 cumulative_entries_count=2, denials_root=sl.SMT_EMPTY_ROOT,
                 prev_checkpoint_id=_h32(f"{label}-fabricated-cp2-state") if rewrite_history else sl.checkpoint_state_id(cp2_p),
                 prev_log_outpoint={"txid": t2, "vout": 1}, seq=3)
    cp3 = sl.sign_envelope(cp3_p, [sk])  # WITHHELD: only its content_addr ever appears (in the 0x14 OP_RETURN of t3)
    c2 = sl.ckpt_leaf(3, sl.checkpoint_state_id(cp3_p))
    leaves4 = hist_for_cp3 + [c2]
    cp4_p = dict(common, batch_count=0, batch_root=sl.EMPTY_BATCH_ROOT, checkpoints_root=sl.rfc9162_mth(leaves4).hex(),
                 cumulative_entries_count=2, denials_root=sl.SMT_EMPTY_ROOT,  # X's revocation DELETED
                 prev_checkpoint_id=sl.checkpoint_state_id(cp3_p), prev_log_outpoint={"txid": t3, "vout": 1}, seq=4)
    cp4 = sl.sign_envelope(cp4_p, [sk])
    ch = copy.deepcopy(eco["chain_at_cp1"])
    ch["txs"][t1]["outputs"]["1"]["spent_by_txid"] = t2
    hts = {t2: (749300, cp2, t1, t3), t3: (749400, cp3, t2, t4), t4: (749500, cp4, t3, None)}
    for tx, (h, env, prev, nxt) in hts.items():
        ch["txs"][tx] = {"block_hash": _h32(f"{label}-b{h}"), "confirmed_height": h, "inputs": [rm.make_policy_input(prev, 1, seal_pol)],
                         "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(env)).hex(),
                         "outputs": {"1": {"script_pubkey_hex": _spk(seal_pol), **({"spent_by_txid": nxt} if nxt else {})}}}
    rm.normalize_chain_fixture(ch, extra_policies=[seal_pol, eco["iss_pol"]], upgrade_witness_w=True)
    ch_at_cp2 = copy.deepcopy(ch)
    for tx in (t3, t4):
        ch_at_cp2["txs"].pop(tx)
    ch_at_cp2["txs"][t2]["outputs"]["1"].pop("spent_by_txid", None)
    honest_leaves4 = [c0, c1, c2]
    return {"eco": eco, "cp2": cp2, "cp3": cp3, "cp4": cp4, "t2": t2, "t3": t3, "t4": t4, "ch": ch, "ch_at_cp2": ch_at_cp2,
            "kv2": kv2, "b2_proof": b2_proofs[e_rev], "leaves4": leaves4, "honest_leaves4": honest_leaves4, "lid": lid, "dk": dk}


def main() -> int:
    ok = True
    spec = open(os.path.join(REPO, "spec/SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
    for pat in [r"if `ex_head.block_hash` was genuinely orphaned in a reorg",
                r"at `seq > ex_head.max_seq` \(reorg jump\): the presenter MUST supply the checkpoint at `ex_head.max_seq` with its RFC 9162 inclusion proof",
                r"skipped historical payload `prev_checkpoint_id` / `checkpoints_root` / `cumulative_entries_count` integrity is publicly policed by \*\*Mode 4"]:
        f = re.search(pat, spec) is not None
        print(f"[spec] {'found' if f else 'MISSING'}: {pat}")
        ok &= f
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True, require_jsonschema=False)
    A = build("poc-wh", rewrite_history=True)
    eco = A["eco"]
    item = eco["item_env"]
    j = sv.FencedJournal.from_dict({"journal_id": _h32("poc-wh-j"), "chain_scope": ["main", GEN]})
    ctx2 = {"batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
            "head_checkpoint": A["cp2"], "head_checkpoint_txid": A["t2"], "checkpoints_proof": sl.rfc9162_inclusion_proof(A["honest_leaves4"][:1], 0),
            "smt_proof": sl.smt_prove(A["kv2"], A["dk"]), "state_record": eco["rev1_env"]}
    r = v.verify_notary_act(item, None, sv.ChainView(A["ch_at_cp2"]), journal=j, log_ctx=ctx2)
    print(f"[1] stateful verifier, head cp2 (X revoked) -> {r.verdict} {r.refusal_code}; journal max_seq={j.log_heads.get(A['lid'], {}).get('max_seq')}")
    ok &= r.refusal_code == "LOG_ENTRY_REVOKED" and j.log_heads.get(A["lid"], {}).get("max_seq") == 2
    chv = sv.ChainView(A["ch"])
    ctx4 = {"batch_proof": eco["b1_proof"], "checkpoint": eco["cp1_env"], "checkpoint_txid": eco["cp1_tx"],
            "head_checkpoint": A["cp4"], "head_checkpoint_txid": A["t4"], "checkpoints_proof": sl.rfc9162_inclusion_proof(A["leaves4"], 0),
            "smt_proof": sl.smt_prove({}, A["dk"])}
    r = v.verify_notary_act(item, None, chv, journal=j, log_ctx=ctx4)
    print(f"[2] same stateful verifier, head cp4 (jump 2->4 over withheld cp3, X deleted, history rewritten) -> {r.verdict} {r.refusal_code}; "
          f"closures={len(j.closures)}")
    ok &= r.verdict == "ADMIT" and len(j.closures) == 0
    r = v.verify_notary_act(item, None, chv, journal=None, log_ctx=ctx4)
    print(f"[3] cold verifier, head cp4 -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    base_f = {"fraud_mode": "illegal_reversion", "genesis": GEN, "genesis_seal_outpoint": eco["gen_op"], "log_id": A["lid"],
              "network": "main", "role": "notary", "type": "seallink-log-fraud/1"}
    f3 = dict(base_f, checkpoints_proof=sl.rfc9162_inclusion_proof(A["honest_leaves4"], 1), cp_a=A["cp2"], cp_a_txid=A["t2"],
              cp_b=A["cp4"], cp_b_txid=A["t4"], rec_a=eco["rev1_env"], smt_proof_a=sl.smt_prove(A["kv2"], A["dk"]),
              smt_proof_b=sl.smt_prove({}, A["dk"]))
    r = v.verify_log_fraud(f3, chv, journal=sv.FencedJournal.from_dict({"journal_id": _h32("poc-wh-f3"), "chain_scope": ["main", GEN]}))
    print(f"[4a] Mode 3 (3a deletion) cp_a=cp2 -> cp_b=cp4, honest-history checkpoints_proof -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE"
    f2 = dict(base_f, fraud_mode="revocation_omission", batch_proof=A["b2_proof"], checkpoints_proof=sl.rfc9162_inclusion_proof(A["honest_leaves4"], 1),
              cp_a=A["cp2"], cp_a_txid=A["t2"], cp_b=A["cp4"], cp_b_txid=A["t4"], revocation=eco["rev1_env"], smt_proof=sl.smt_prove({}, A["dk"]))
    r = v.verify_log_fraud(f2, chv)
    print(f"[4b] Mode 2 (revocation_omission) cp_a=cp2 -> cp_b=cp4 -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE"
    guess_cp3 = sl.sign_envelope(dict(A["cp3"]["payload"], checkpoints_root=sl.rfc9162_mth(A["honest_leaves4"][:2]).hex()), [eco["iss_role"]["sk"]])
    f4 = dict(base_f, fraud_mode="invalid_checkpoint_chain", cp_next=A["cp4"], cp_next_txid=A["t4"], cp_prev=guess_cp3, cp_prev_txid=A["t3"])
    r = v.verify_log_fraud(f4, chv)
    print(f"[4c] Mode 4 needs cp3's withheld payload; best-effort reconstruction -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE"
    has_leaf = sl.rfc9162_verify_inclusion(A["honest_leaves4"][1], 1, 3, sl.rfc9162_inclusion_proof(A["honest_leaves4"], 1)["hashes"], A["cp4"]["payload"]["checkpoints_root"])
    print(f"[4d] real cp2 leaf provably inside cp4.checkpoints_root: {has_leaf} (the operator replaced it; the UTXO spine cp4->cp3->cp2 is not admissible ancestry evidence)")
    # Control: same deletion, honest history
    B = build("poc-wh-ctl", rewrite_history=False)
    fb = dict(base_f, genesis_seal_outpoint=B["eco"]["gen_op"], log_id=B["lid"], checkpoints_proof=sl.rfc9162_inclusion_proof(B["honest_leaves4"], 1),
              cp_a=B["cp2"], cp_a_txid=B["t2"], cp_b=B["cp4"], cp_b_txid=B["t4"], rec_a=B["eco"]["rev1_env"],
              smt_proof_a=sl.smt_prove(B["kv2"], B["dk"]), smt_proof_b=sl.smt_prove({}, B["dk"]))
    r = v.verify_log_fraud(fb, sv.ChainView(B["ch"]))
    print(f"[5] control: identical deletion but cp4 keeps the real cp2 leaf, prover HAS cp3's payload -> Mode 3 {r.verdict} {r.refusal_code} {r.details.get('closure_cause') if r.details else ''}")
    ok &= r.verdict == "ADMIT"
    # [6] honest history, but cp3 withheld: the audit path of cp2 in cp4 (tree [C0, C1, C2]) is [C0, C(cp3)] and C(cp3) needs sid(cp3)
    guess_leaf = sl.ckpt_leaf(3, _h32("poc-wh-ctl-guess-sid3"))
    fb6 = dict(fb, checkpoints_proof=sl.rfc9162_inclusion_proof([B["honest_leaves4"][0], B["honest_leaves4"][1], guess_leaf], 1))
    r = v.verify_log_fraud(fb6, sv.ChainView(B["ch"]))
    print(f"[6] honest history but cp3 payload withheld from the prover (audit path needs C(cp3)) -> Mode 3 {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE"
    if ok:
        print("CONFIRMED: withholding one intermediate checkpoint payload lets a 0x14 operator rewrite checkpoints_root history and delete a "
              "revocation; Modes 2/3/4 cannot prove it and a stateful verifier that saw the revocation accepts the non-reorg jump and re-admits the item")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

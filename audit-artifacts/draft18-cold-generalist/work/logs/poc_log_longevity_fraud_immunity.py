#!/usr/bin/env python3
"""PoC (domain: 0x14 logs / fraud proofs): a 0x14 log that is simply LONG escapes every
seallink-log-fraud/1 mode, while stateful verifiers keep admitting its items, and cold
verifiers are permanently locked out even with a pinned expected_log_id.

Normative basis (checked mechanically below):
  * SPEC-05 §6.4: every checkpoint in a fraud proof "MUST trace its single-use-seal chain back
    to genesis_seal_outpoint".
  * SPEC-05 §6.2: per-call cumulative cold-walk budget max_total_0x14_steps = 16384
    ("refusing CHAIN_FRAME_INVALID if exceeded"); handover is only a SHOULD ("Operators SHOULD
    execute a handover at least every <= 4096 checkpoints").
  * SPEC-05 §6.1: "(cold verifiers on long-lived logs pin a recent epoch expected_log_id)" --
    but the algorithm never lets a pinned expected_log_id shorten the walk.
  * Stateful verifiers advance log-head in O(1) (seq == max_seq + 1) and never re-walk, and
    nothing makes them refuse a log whose seq has outgrown the fraud-provable range.

Scenario: honest-looking log, K = 16386 checkpoints, no handover (operator ignores the SHOULD).
cp_K batches revocation rev1 (0x02 || content_addr(rev1)) for act A but cp_K.denials_root omits
it (Mode 2 revocation_omission, cp_a == cp_b == cp_K).
  1. Control: identical fraud on a 4-checkpoint log -> verify_log_fraud ADMIT (LOG_COMPROMISED).
  2. Stateful verifier that tracked the log (head at seq K-1) verifies cp_K in O(1) and ADMITS act A.
  3. verify_log_fraud on the long log -> REFUSE CHAIN_FRAME_INVALID, zero closures, so act A stays
     admitted by every stateful verifier forever.
  4. Same fraud object with max_total_0x14_steps raised to 20000 -> ADMIT: the budget alone blocks it.
  5. Cold verifier with expected_log_id pinned to the log's own log_id -> REFUSE CHAIN_FRAME_INVALID.

Intermediate checkpoints cp_2..cp_{K-2} are real payloads (their checkpoint_state_id feeds the
RFC 9162 checkpoints_root), but only cp_1, cp_{K-1}, cp_K are BIP-340 signed: the cold walk
(_verify_0x14_utxo_chain) only authenticates the UTXO spine + 0x14 framing + Profile W, never the
intermediate envelopes, so this does not change any verdict.
"""
from __future__ import annotations

import copy
import os
import re
import sys
import time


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


def build_long_log(K: int, label: str) -> dict:
    eco = bd11._build_log_ecosystem(label, role="notary")
    sk = eco["iss_role"]["sk"]
    seal_pol = eco["seal_pol"]
    gen_op = eco["gen_op"]
    log_id = eco["log_id"]
    dk = eco["denial_key"]
    base = copy.deepcopy(eco["chain_at_cp1"])
    rm.normalize_chain_fixture(base, extra_policies=[seal_pol, eco["iss_pol"]], upgrade_witness_w=True)
    blocks = base["blocks"]
    h2b = {h: b for b, h in blocks.items()}

    def blk(h: int) -> str:
        if h not in h2b:
            b = _h32(f"{label}-blk-{h}")
            h2b[h] = b
            blocks[b] = h
        return h2b[h]

    cp1_env = eco["cp1_env"]
    cp1_p = cp1_env["payload"]
    cp1_tx = eco["cp1_tx"]
    envs = {1: cp1_env}
    pays = {1: cp1_p}
    txids = {1: cp1_tx}
    peaks: list[str] = []  # peaks over leaves C_0..C_{i-2}
    rev1_entry = sl.log_entry_digest(0x02, eco["rev1_ca"])
    bK_root, bK_proofs = sl.build_log_batch_root([rev1_entry])
    per_block = 22
    seal_spk = _spk(seal_pol)
    leaves: list[bytes] = []
    cum = cp1_p["cumulative_entries_count"]
    for i in range(2, K + 1):
        prev_sid = sl.checkpoint_state_id(pays[i - 1])
        leaf = sl.ckpt_leaf(i - 1, prev_sid)
        leaves.append(leaf)
        new_root = sl.rfc9162_append_leaf_to_peaks(peaks, i - 2, leaf)
        # advance peaks (same algorithm as rfc9162_append_leaf_to_peaks but keeping the peak list)
        cur = leaf
        t = i - 2
        rem = [bytes.fromhex(x) for x in peaks]
        while t & 1:
            cur = sl.ckpt_node(rem.pop(), cur)
            t >>= 1
        rem.append(cur)
        peaks = [x.hex() for x in rem]
        is_last = i == K
        batch_count = 1 if is_last else 0
        cum += batch_count
        p = {
            "batch_count": batch_count,
            "batch_root": bK_root if is_last else sl.EMPTY_BATCH_ROOT,
            "checkpoints_root": new_root,
            "cumulative_entries_count": cum,
            "denials_root": sl.SMT_EMPTY_ROOT,  # cp_K OMITS rev1 although it batches it (fraud)
            "genesis": GEN,
            "genesis_seal_outpoint": gen_op,
            "issuer": cp1_p["issuer"],
            "log_id": log_id,
            "network": "main",
            "next_log_policy": seal_pol,
            "next_log_vout": 1,
            "prev_checkpoint_id": prev_sid,
            "prev_log_outpoint": {"txid": txids[i - 1], "vout": 1},
            "role": "notary",
            "seq": i,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        pays[i] = p
        txids[i] = _h32(f"{label}-cp{i}-tx")
        if i in (K - 1, K):
            envs[i] = sl.sign_envelope(p, [sk])
            commit = sl.content_addr(envs[i])
        else:
            commit = sl.sha256(sl.jcs_encode(p)).hex()  # never re-verified by the cold walk
        if i == K:
            h = 750000
        elif i == K - 1:
            h = 749990
        else:
            h = 749201 + (i - 2) // per_block
        base["txs"][txids[i]] = {
            "block_hash": blk(h),
            "block_time": 1795220000,
            "confirmed_height": h,
            "inputs": [rm.make_policy_input(txids[i - 1], 1, seal_pol)],
            "opreturn_hex": sl.encode_opreturn(0x14, commit).hex(),
            "outputs": {"1": {"script_pubkey_hex": seal_spk}},
        }
        base["txs"][txids[i - 1]]["outputs"]["1"]["spent_by_txid"] = txids[i]
    assert sl.rfc9162_mth(leaves).hex() == pays[K]["checkpoints_root"]
    chain_full = base
    chain_pre = copy.deepcopy(base)
    chain_pre["txs"].pop(txids[K])
    chain_pre["txs"][txids[K - 1]]["outputs"]["1"].pop("spent_by_txid", None)
    fraud = {
        "batch_proof": bK_proofs[rev1_entry],
        "cp_a": envs[K], "cp_a_txid": txids[K],
        "cp_b": envs[K], "cp_b_txid": txids[K],
        "fraud_mode": "revocation_omission", "genesis": GEN, "genesis_seal_outpoint": gen_op,
        "log_id": log_id, "network": "main", "revocation": eco["rev1_env"], "role": "notary",
        "smt_proof": sl.smt_prove({}, dk), "type": "seallink-log-fraud/1",
    }
    log_ctx = {
        "batch_proof": eco["b1_proof"],
        "checkpoint": cp1_env, "checkpoint_txid": cp1_tx,
        "head_checkpoint": envs[K], "head_checkpoint_txid": txids[K],
        "checkpoints_proof": sl.rfc9162_inclusion_proof(leaves, 0),
        "smt_proof": sl.smt_prove({}, dk),
    }
    return {
        "eco": eco, "K": K, "chain_full": chain_full, "chain_pre": chain_pre, "envs": envs,
        "txids": txids, "fraud": fraud, "log_ctx": log_ctx, "log_id": log_id,
    }


def mk_verifier(steps: int = 16384) -> sv.Tier1Verifier:
    return sv.Tier1Verifier(
        pinned_network="main", pinned_genesis=GEN, operator_min_depth=1, enforce_schemas=True,
        require_jsonschema=False, max_total_0x14_steps=steps,
    )


def mk_journal(tag: str) -> sv.FencedJournal:
    return sv.FencedJournal.from_dict({"journal_id": _h32(tag), "chain_scope": ["main", GEN]})


def main() -> int:
    ok = True
    spec = open(os.path.join(REPO, "spec/SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
    need = [
        r"MUST trace its single-use-seal chain back to `genesis_seal_outpoint`",
        r"max_total_0x14_steps = 16384",
        r"Operators SHOULD execute a handover at least every \*\*`<= 4096` checkpoints\*\*",
        r"cold verifiers on long-lived logs pin a recent epoch `expected_log_id`",
    ]
    for pat in need:
        found = re.search(pat, spec) is not None
        print(f"[spec] {'found' if found else 'MISSING'}: {pat}")
        ok &= found
    vsrc = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read()
    pin_only = "if expected_log_id is not None and expected_log_id not in ({log_id} | valid_pred_lids):" in vsrc
    print(f"[verifier] expected_log_id is only a membership check (no walk truncation): {pin_only}")
    ok &= pin_only

    t0 = time.time()
    # 1. Control: short log
    small = build_long_log(4, "poc-lg-small")
    v = mk_verifier()
    r = v.verify_log_fraud(small["fraud"], sv.ChainView(small["chain_full"]), journal=mk_journal("poc-lg-j0"))
    print(f"[1] control K=4 revocation_omission fraud -> {r.verdict} {r.refusal_code} {r.details.get('closure_cause') if r.details else ''}")
    ok &= r.verdict == "ADMIT"

    K = 16386
    big = build_long_log(K, "poc-lg-big")
    print(f"    built K={K} log in {time.time() - t0:.1f}s")
    eco = big["eco"]
    # 2. Stateful verifier: saw cp_{K-1} as head (cold walk K-2 = 16384 steps, exactly the budget), then cp_K
    j = mk_journal("poc-lg-j1")
    r = v.verify_log_checkpoint(big["envs"][K - 1], big["txids"][K - 1], sv.ChainView(big["chain_pre"]), journal=j)
    print(f"[2a] stateful verifier persists head seq={K-1} -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    ch_full = sv.ChainView(big["chain_full"])
    r = v.verify_notary_act(eco["item_env"], None, ch_full, journal=j, log_ctx=big["log_ctx"], expected_log_id=big["log_id"])
    print(f"[2b] stateful verifier, act A whose revocation is batched in cp_K (omitted from denials_root) -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    # 3. Fraud proof on the long log, submitted to the very stateful verifier that holds log-head seq=K
    n_cl = len(j.closures)
    r = v.verify_log_fraud(big["fraud"], ch_full, journal=j)
    print(f"[3] revocation_omission fraud on K={K} log (default max_total_0x14_steps=16384), submitted to the stateful verifier holding log-head seq={K} -> {r.verdict} {r.refusal_code}; new closures={len(j.closures) - n_cl}")
    ok &= r.verdict == "REFUSE" and r.refusal_code == "CHAIN_FRAME_INVALID" and len(j.closures) == n_cl
    r = v.verify_notary_act(eco["item_env"], None, ch_full, journal=j, log_ctx=big["log_ctx"])
    print(f"[3b] stateful verifier after failed fraud submission still admits act A -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "ADMIT"
    # 4. Causality: same fraud object, larger budget
    r = mk_verifier(20000).verify_log_fraud(big["fraud"], ch_full, journal=mk_journal("poc-lg-j3"))
    print(f"[4] same fraud object with max_total_0x14_steps=20000 -> {r.verdict} {r.refusal_code} (fraud is real; only the budget blocks it)")
    ok &= r.verdict == "ADMIT"
    # 5. Cold verifier with pinned expected_log_id
    r = v.verify_notary_act(eco["item_env"], None, ch_full, journal=None, log_ctx=big["log_ctx"], expected_log_id=big["log_id"])
    print(f"[5] cold verifier, expected_log_id pinned to this very log_id -> {r.verdict} {r.refusal_code}")
    ok &= r.verdict == "REFUSE" and r.refusal_code == "CHAIN_FRAME_INVALID"
    print(f"elapsed {time.time() - t0:.1f}s")
    if ok:
        print("CONFIRMED: a 0x14 log longer than max_total_0x14_steps+1 checkpoints is immune to all seallink-log-fraud/1 modes "
              "(CHAIN_FRAME_INVALID, zero closures) while stateful verifiers keep admitting its revoked items; cold verifiers are "
              "locked out even with expected_log_id pinned")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

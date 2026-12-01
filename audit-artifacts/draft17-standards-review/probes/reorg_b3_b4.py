#!/usr/bin/env python3
"""B3 / B4 reorg probes (draft.17 standards review). Offline, deterministic, no wallet or network.

B3 - transitive honest-RBF `checkpoint_state_id` for `0x14` logs (SPEC-05 §6, SL-CONT-012):
  * `b3_hash`        independent recomputation of state ids, prev_checkpoint_id and the RFC 9162
                     `checkpoints_root`, then a fee replacement of T_1 (forcing new T_2', T_3').
  * `b3_same_seq`    real verifier: head persisted at seq k (k = 1, 2, 3) on the original chain,
                     reorg to the RBF chain, cp_k' presented at the same seq.
  * `b3_walk`        one journal: head at seq 1, reorg, then cp1' -> cp2' -> cp3'.
  * `b3_jump`        head at seq 1, reorg, cp3' presented directly (reorg_prev_checkpoint proof).
  * `b3_substitute`  same seq on the reorged chain but only `batch_root` or only `denials_root`
                     differs -> must refuse LOG_COMPROMISED with one durable closure.
  * `b3_fraud_4c`    Mode 4 (4c) `invalid_checkpoint_chain` on the honest RBF pair vs a
                     legacy object-id linkage.
  * `b3_controls`    forged signer / foreign OP_RETURN commitment must be refused (setup is live).
B4 - SL-IDEN-008 removal marks and manifest-head recording (SPEC-03 §3.2, SPEC-06 §6):
  * `b4_reorg`       removal mark produced by the verifier itself, carried over a reorg,
                     re-add at seq <= removed (refuse) / > removed (admit), and the
                     fork-dependent clearing of the mark.
  * `b4_d16_witness` the draft.16 witness (manually journaled orphaned head with removed_sets).
  * `b4_login`       named SSH login with the fixture's empty journal: journal deltas.
  * `b4_replay`      manifest-head + removed_sets survive replay_persisted_entries.
"""
from __future__ import annotations

import copy
import struct
from typing import Any

from _common import GENESIS_MAIN, Repo, canonical, h32, main_for, result, sha, tag

TIP_OK = 750010


# ----------------------------------------------------------------------------------------------
# Independent primitives (from SPEC-05 §6 text; NOT taken from seallink_ref)
# ----------------------------------------------------------------------------------------------
def state_id(payload: dict) -> str:
    """checkpoint_state_id = SHA256(JCS(payload minus prev_log_outpoint))."""
    return sha(canonical({k: v for k, v in payload.items() if k != "prev_log_outpoint"})).hex()


def ckpt_leaf(i_plus_1: int, sid_hex: str) -> bytes:
    return tag("seallink-log-ckpt-leaf/1", struct.pack(">Q", i_plus_1) + bytes.fromhex(sid_hex))


def mth(leaves: list[bytes]) -> bytes:
    """RFC 9162 §2.1.1 MTH with SealLink node/empty tags."""
    if not leaves:
        return tag("seallink-log-ckpt-empty/1", b"")
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return tag("seallink-log-ckpt-node/1", mth(leaves[:k]) + mth(leaves[k:]))


def ckpt_root(prev_sids: list[str]) -> str:
    return mth([ckpt_leaf(i + 1, s) for i, s in enumerate(prev_sids)]).hex()


def inclusion_proof(leaves: list[bytes], m: int) -> list[str]:
    """RFC 9162 §2.1.3.1 PATH(m, D[n])."""
    n = len(leaves)
    if n <= 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if m < k:
        return inclusion_proof(leaves[:k], m) + [mth(leaves[k:]).hex()]
    return inclusion_proof(leaves[k:], m - k) + [mth(leaves[:k]).hex()]


# ----------------------------------------------------------------------------------------------
# Fixture plumbing (legitimate inputs from the published builders; never the oracle)
# ----------------------------------------------------------------------------------------------
class Ctx:
    def __init__(self, r: Repo) -> None:
        self.r, self.sl, self.sv = r, r.sl, r.sv
        self.bd11 = r.mod("build_draft11_suite")
        self.rm = r.mod("build_refusal_matrix")
        self.eco = self.bd11._build_log_ecosystem("d17-audit-b3", role="notary", with_4_checkpoints=True)
        e = self.eco
        self.orig_p = {1: e["cp1_env"]["payload"], 2: e["cp2_env"]["payload"], 3: e["cp3_env"]["payload"]}
        self.orig_env = {1: e["cp1_env"], 2: e["cp2_env"], 3: e["cp3_env"]}
        self.orig_tx = {1: e["cp1_tx"], 2: e["cp2_tx"], 3: e["cp3_tx"]}
        self.orig_chain = {1: e["chain_at_cp1"], 2: e["chain_at_cp2"], 3: e["chain_at_cp3"]}

    def verifier(self):
        return self.sv.Tier1Verifier(
            pinned_network="main",
            pinned_genesis=GENESIS_MAIN,
            operator_min_depth=1,
            enforce_schemas=True,
            require_jsonschema=True,
        )

    def journal(self, label: str):
        return self.sv.FencedJournal(h32(f"d17-audit-{label}"), chain_scope=("main", GENESIS_MAIN))

    def norm(self, chain: dict) -> dict:
        ch = copy.deepcopy(chain)
        self.rm.normalize_chain_fixture(ch)
        return ch

    def sign(self, payload: dict) -> dict:
        return self.sl.sign_envelope(payload, [self.eco["iss_role"]["sk"]])

    def rebuilt_chain(self, label: str, upto: int, keep: int = 0, mutate: dict | None = None):
        """Reorged chain: originals 1..keep stay, positions keep+1..upto are re-anchored in new txs/blocks.

        Honest replacement keeps every semantic field; `prev_log_outpoint` follows the new spend chain,
        `prev_checkpoint_id` / `checkpoints_root` are recomputed from (possibly mutated) state ids.
        `mutate = {seq: {field: value}}` substitutes semantic fields on the winning fork.
        """
        sl, rm, e = self.sl, self.rm, self.eco
        mutate = mutate or {}
        ch = copy.deepcopy(self.orig_chain[3])
        for i in range(keep + 1, 4):
            ch["txs"].pop(self.orig_tx[i], None)
        heights = {1: 749201, 2: 749991, 3: 749995}
        txids = dict(self.orig_tx)
        envs, pays = {}, {}
        sids: dict[int, str] = {}
        for i in range(1, upto + 1):
            if i <= keep:
                pays[i], envs[i] = self.orig_p[i], self.orig_env[i]
                sids[i] = sl.checkpoint_state_id(pays[i])
                continue
            txids[i] = h32(f"{label}-T{i}'")
            p = copy.deepcopy(self.orig_p[i])
            if i == 1:
                p["prev_log_outpoint"] = copy.deepcopy(e["gen_op"])
            else:
                p["prev_log_outpoint"] = {"txid": txids[i - 1], "vout": 1}
                p["prev_checkpoint_id"] = sids[i - 1]
                p["checkpoints_root"] = sl.rfc9162_mth([sl.ckpt_leaf(j, sids[j]) for j in range(1, i)]).hex()
            p.update(mutate.get(i, {}))
            pays[i], envs[i] = p, self.sign(p)
            sids[i] = sl.checkpoint_state_id(p)
            prev_in = e["gen_op"] if i == 1 else {"txid": txids[i - 1], "vout": 1}
            ch["txs"][txids[i]] = {
                "block_hash": h32(f"{label}-blk{i}'"),
                "confirmed_height": heights[i],
                "inputs": [rm.make_policy_input(prev_in["txid"], prev_in["vout"], e["seal_pol"])],
                "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(envs[i])).hex(),
                "outputs": {"1": {"script_pubkey_hex": rm._spk_hex(e["seal_pol"])}},
            }
        # link spends: genesis seal -> T_1 -> ... -> T_upto (head output unspent)
        ch["txs"][e["gen_op"]["txid"]]["outputs"]["0"]["spent_by_txid"] = txids[1]
        for i in range(1, upto + 1):
            outs = ch["txs"][txids[i]]["outputs"]["1"]
            outs.pop("spent_by_txid", None)
            if i < upto:
                outs["spent_by_txid"] = txids[i + 1]
        for i in range(upto + 1, 4):
            ch["txs"].pop(self.orig_tx[i], None)
        return self.norm(ch), envs, txids, pays

    def head(self, j, log_id: str) -> dict | None:
        h = j.log_heads.get(log_id)
        if h is None:
            return None
        return {k: h.get(k) for k in ("max_seq", "checkpoint_txid", "block_hash", "checkpoint_state_id", "checkpoint_object_id")}

    def run(self, v, j, env, txid, chain, **kw) -> dict:
        n0, c0 = len(j.entries), self._closure_entries(j)
        res = v.verify_log_checkpoint(env, txid, self.sv.ChainView(chain), journal=j, **kw)
        return {
            **result(res),
            "entries_delta": len(j.entries) - n0,
            "closure_entries_delta": self._closure_entries(j) - c0,
            "new_entry_kinds": [x["kind"] for x in j.entries[n0:]],
        }

    @staticmethod
    def _closure_entries(j) -> int:
        return sum(1 for x in j.entries if x["kind"] == "closure")


# ----------------------------------------------------------------------------------------------
# B3 probes
# ----------------------------------------------------------------------------------------------
def b3_hash(r: Repo) -> dict:
    c = Ctx(r)
    sl = c.sl
    p = c.orig_p
    sid = {i: state_id(p[i]) for i in (1, 2, 3)}
    checks = {
        "independent_sid_equals_reference": all(sid[i] == sl.checkpoint_state_id(p[i]) for i in (1, 2, 3)),
        "prev_checkpoint_id_is_state_id": p[2]["prev_checkpoint_id"] == sid[1] and p[3]["prev_checkpoint_id"] == sid[2],
        "empty_root_seq1": p[1]["checkpoints_root"] == ckpt_root([]) == sl.EMPTY_CHECKPOINTS_ROOT,
        "root_seq2": p[2]["checkpoints_root"] == ckpt_root([sid[1]]),
        "root_seq3": p[3]["checkpoints_root"] == ckpt_root([sid[1], sid[2]]),
    }
    # Fee replacement of T_1: T_1 -> T_1' (cp1 payload unchanged: it spends the genesis seal),
    # T_2 must spend (T_1', 1) -> T_2'; T_3 must spend (T_2', 1) -> T_3'.
    t1n, t2n = h32("fee-replaced T_1'"), h32("forced T_2'")
    q1 = copy.deepcopy(p[1])
    q2 = {**copy.deepcopy(p[2]), "prev_log_outpoint": {"txid": t1n, "vout": 1}, "prev_checkpoint_id": state_id(q1)}
    q2["checkpoints_root"] = ckpt_root([state_id(q1)])
    q3 = {**copy.deepcopy(p[3]), "prev_log_outpoint": {"txid": t2n, "vout": 1}, "prev_checkpoint_id": state_id(q2)}
    q3["checkpoints_root"] = ckpt_root([state_id(q1), state_id(q2)])
    q = {1: q1, 2: q2, 3: q3}
    per_seq = {
        f"seq{i}": {
            "state_id_equal": state_id(p[i]) == state_id(q[i]),
            "object_id_equal": sha(canonical(p[i])).hex() == sha(canonical(q[i])).hex(),
            "changed_fields": sorted(k for k in p[i] if p[i][k] != q[i][k]),
        }
        for i in (1, 2, 3)
    }
    # Control: the draft.16 linkage (prev_checkpoint_id = object_id(prev), leaves over object ids)
    # is NOT transitive -> demonstrates the probe would detect a regression.
    def legacy(chain_p):
        out, prev = [], None
        for i, x in enumerate(chain_p, start=1):
            y = copy.deepcopy(x)
            if i > 1:
                y["prev_checkpoint_id"] = sha(canonical(prev)).hex()
                y["checkpoints_root"] = mth([ckpt_leaf(j + 1, sha(canonical(z)).hex()) for j, z in enumerate(out)]).hex()
            out.append(y)
            prev = y
        return out
    lo, lr = legacy([p[1], p[2], p[3]]), legacy([q1, q2, q3])
    control = {f"seq{i + 1}": state_id(lo[i]) == state_id(lr[i]) for i in range(3)}
    return {"checks": checks, "after_T1_fee_replacement": per_seq, "control_draft16_object_id_linkage_state_equal": control}


def b3_same_seq(r: Repo) -> dict:
    c = Ctx(r)
    out = {}
    for k in (1, 2, 3):
        v, j = c.verifier(), c.journal(f"b3-same-{k}")
        log_id = c.orig_p[k]["log_id"]
        persist = c.run(v, j, c.orig_env[k], c.orig_tx[k], c.norm(c.orig_chain[k]))
        before = c.head(j, log_id)
        ch, envs, txids, _ = c.rebuilt_chain(f"same{k}", upto=k)
        rbf = c.run(v, j, envs[k], txids[k], ch)
        after = c.head(j, log_id)
        row = {
            "persist_original": persist,
            "rbf_same_seq": rbf,
            "head_before": before,
            "head_after": after,
            "state_id_invariant": before is not None and after is not None
            and before["checkpoint_state_id"] == after["checkpoint_state_id"],
            "head_moved_to_new_tx": after is not None and after["checkpoint_txid"] == txids[k],
        }
        if k < 3:  # keep growing on the new branch
            ch2, envs2, txids2, _ = c.rebuilt_chain(f"same{k}", upto=k + 1)
            row["advance_next_seq"] = c.run(v, j, envs2[k + 1], txids2[k + 1], ch2)
        # restart: log head must survive replay
        j2 = c.sv.FencedJournal.replay_persisted_entries(
            j.journal_id, copy.deepcopy(j.entries), chain_scope=j.chain_scope,
            witness_pos=j.witness_pos, witness_commitment=j.witness_commitment,
        )
        row["replay_log_heads_equal"] = j2.check_continuity() is None and j2.log_heads == j.log_heads
        out[f"k{k}"] = row
    # Only the last anchor is fee-bumped (T_k replaced, ancestors untouched): payload identical, txid differs
    last = {}
    for k in (2, 3):
        v, j = c.verifier(), c.journal(f"b3-last-{k}")
        c.run(v, j, c.orig_env[k], c.orig_tx[k], c.norm(c.orig_chain[k]))
        ch, envs, txids, pays = c.rebuilt_chain(f"last{k}", upto=k, keep=k - 1)
        last[f"k{k}"] = {
            "payload_identical": pays[k] == c.orig_p[k],
            "rbf_same_seq": c.run(v, j, envs[k], txids[k], ch),
            "head_txid_updated": c.head(j, c.orig_p[k]["log_id"])["checkpoint_txid"] == txids[k],
        }
    out["last_anchor_only"] = last
    return out


def b3_walk(r: Repo) -> dict:
    """One verifier/journal: head at seq 1 on the original chain, reorg (T_1 fee-bumped), then 1 -> 2 -> 3."""
    c = Ctx(r)
    v, j = c.verifier(), c.journal("b3-walk")
    log_id = c.orig_p[1]["log_id"]
    steps = {"persist_seq1_original": c.run(v, j, c.orig_env[1], c.orig_tx[1], c.norm(c.orig_chain[1]))}
    sids = {}
    for k in (1, 2, 3):
        ch, envs, txids, pays = c.rebuilt_chain("walk", upto=k)
        steps[f"seq{k}_after_T1_replacement"] = c.run(v, j, envs[k], txids[k], ch)
        h = c.head(j, log_id)
        sids[k] = {"journal_state_id": h["checkpoint_state_id"], "original_state_id": c.sl.checkpoint_state_id(c.orig_p[k]),
                   "max_seq": h["max_seq"], "head_txid_is_new": h["checkpoint_txid"] == txids[k]}
    return {"steps": steps, "heads": sids, "closures": len(j.closures)}


def b3_jump(r: Repo) -> dict:
    c = Ctx(r)
    sl = c.sl
    out = {}

    def setup(label):
        v, j = c.verifier(), c.journal(label)
        c.run(v, j, c.orig_env[1], c.orig_tx[1], c.norm(c.orig_chain[1]))
        return v, j

    # honest winning fork, proof of cp1' inside cp3'.checkpoints_root
    v, j = setup("b3-jump-ok")
    ch, envs, txids, pays = c.rebuilt_chain("jump", upto=3)
    leaves = [ckpt_leaf(1, state_id(pays[1])), ckpt_leaf(2, state_id(pays[2]))]
    proof = {"leaf_index": 0, "tree_size": 2, "hashes": inclusion_proof(leaves, 0)}
    out["honest_with_proof"] = c.run(v, j, envs[3], txids[3], ch, reorg_prev_checkpoint=envs[1],
                                     reorg_prev_checkpoint_txid=txids[1], reorg_prev_checkpoints_proof=proof)
    out["honest_head_after"] = c.head(j, pays[3]["log_id"])
    v, j = setup("b3-jump-noproof")
    out["honest_without_proof"] = c.run(v, j, envs[3], txids[3], ch)
    # winning fork carries a different seq-1 batch (consistent batch_count) -> equivocation at max_seq
    v, j = setup("b3-jump-mut")
    fake_root = h32("jump forged batch root")
    chm, envm, txm, paym = c.rebuilt_chain("jumpmut", upto=3, mutate={1: {"batch_root": fake_root}})
    leaves_m = [ckpt_leaf(1, state_id(paym[1])), ckpt_leaf(2, state_id(paym[2]))]
    proof_m = {"leaf_index": 0, "tree_size": 2, "hashes": inclusion_proof(leaves_m, 0)}
    out["mutated_seq1_with_proof"] = c.run(v, j, envm[3], txm[3], chm, reorg_prev_checkpoint=envm[1],
                                           reorg_prev_checkpoint_txid=txm[1], reorg_prev_checkpoints_proof=proof_m)
    # Control (no reorg, head at seq 1 still active): SPEC-05 requires the inclusion proof only for an
    # orphaned head. A seq-3 jump over an intermediate cp2 whose prev_checkpoint_id is broken, or whose
    # checkpoints_root omits the persisted seq-1 state, is not detected by the cold walk itself
    # (left to Mode-4 fraud proofs).
    v, j = setup("b3-jump-nonreorg-broken")
    chb, envb, txb, _ = c.rebuilt_chain("jumpbroken", upto=3, keep=1, mutate={2: {"prev_checkpoint_id": h32("broken link")}})
    out["nonreorg_jump_broken_intermediate_link"] = c.run(v, j, envb[3], txb[3], chb)
    v, j = setup("b3-jump-nonreorg-root")
    chr_, envr, txr, _ = c.rebuilt_chain("jumproot", upto=3, keep=1,
                                         mutate={3: {"checkpoints_root": ckpt_root([h32("not S1"), state_id(c.orig_p[2])])}})
    out["nonreorg_jump_root_omits_persisted_state"] = c.run(v, j, envr[3], txr[3], chr_)
    return out


def b3_substitute(r: Repo) -> dict:
    c = Ctx(r)
    out = {}
    for k in (2, 3):
        for field in ("batch_root", "denials_root"):
            for variant, keep in (("full_reorg_T1_replaced", 0), ("last_block_only", k - 1)):
                label = f"sub-{k}-{field}-{variant}"
                v, j = c.verifier(), c.journal(label)
                c.run(v, j, c.orig_env[k], c.orig_tx[k], c.norm(c.orig_chain[k]))
                mut: dict[str, Any] = {field: h32(f"forged {field} {k}")}
                if field == "batch_root" and c.orig_p[k]["batch_count"] == 0:
                    # keep the payload internally consistent (non-empty root needs batch_count >= 1)
                    mut.update(batch_count=1, cumulative_entries_count=c.orig_p[k]["cumulative_entries_count"] + 1)
                ch, envs, txids, pays = c.rebuilt_chain(label, upto=k, keep=keep, mutate={k: mut})
                row = {
                    "only_changed_semantic_fields": sorted(x for x in pays[k] if x != "prev_log_outpoint" and pays[k][x] != c.orig_p[k][x]),
                    "substituted": c.run(v, j, envs[k], txids[k], ch),
                }
                # permanence: the honest replacement is refused afterwards, closure survives replay
                chh, envh, txh, _ = c.rebuilt_chain(label + "-honest", upto=k, keep=keep)
                row["honest_after_closure"] = c.run(v, j, envh[k], txh[k], chh)
                j2 = c.sv.FencedJournal.replay_persisted_entries(
                    j.journal_id, copy.deepcopy(j.entries), chain_scope=j.chain_scope,
                    witness_pos=j.witness_pos, witness_commitment=j.witness_commitment,
                )
                row["closure_survives_replay"] = j2.check_continuity() is None and j2.closures == j.closures and len(j2.closures) > 0
                out[label] = row
    # seq 2 has batch_count = 0: changing ONLY batch_root makes the payload internally inconsistent
    v, j = c.verifier(), c.journal("sub-2-batch_root-only")
    c.run(v, j, c.orig_env[2], c.orig_tx[2], c.norm(c.orig_chain[2]))
    ch, envs, txids, _ = c.rebuilt_chain("sub2only", upto=2, mutate={2: {"batch_root": h32("only root")}})
    out["seq2_batch_root_only_inconsistent"] = c.run(v, j, envs[2], txids[2], ch)
    return out


def b3_fraud_4c(r: Repo) -> dict:
    c = Ctx(r)
    sl = c.sl
    ch, envs, txids, pays = c.rebuilt_chain("fraud", upto=3)
    peaks = sl.rfc9162_peaks([sl.ckpt_leaf(1, sl.checkpoint_state_id(pays[1]))])

    def fraud(cp_next, nx_tx, cp_prev, pv_tx):
        return {
            "cp_next": cp_next, "cp_next_txid": nx_tx, "cp_prev": cp_prev, "cp_prev_txid": pv_tx,
            "fraud_mode": "invalid_checkpoint_chain", "genesis": GENESIS_MAIN,
            "genesis_seal_outpoint": c.eco["gen_op"], "log_id": pays[1]["log_id"], "network": "main",
            "peaks": peaks, "role": "notary", "type": "seallink-log-fraud/1",
        }

    out = {}
    v, j = c.verifier(), c.journal("fraud-honest")
    out["honest_rbf_pair_is_not_fraud"] = result(v.verify_log_fraud(fraud(envs[3], txids[3], envs[2], txids[2]), c.sv.ChainView(ch), journal=j))
    out["honest_closures"] = len(j.closures)
    # legacy linkage: prev_checkpoint_id = object_id(cp2') instead of checkpoint_state_id(cp2')
    leg = copy.deepcopy(pays[3])
    leg["prev_checkpoint_id"] = sl.object_id(pays[2])
    leg_env = c.sign(leg)
    chl = copy.deepcopy(ch)
    chl["txs"][txids[3]]["opreturn_hex"] = sl.encode_opreturn(0x14, sl.content_addr(leg_env)).hex()
    v, j = c.verifier(), c.journal("fraud-legacy")
    out["object_id_linkage_is_fraud_4c"] = result(v.verify_log_fraud(fraud(leg_env, txids[3], envs[2], txids[2]), c.sv.ChainView(chl), journal=j))
    out["legacy_closures"] = len(j.closures)
    return out


def b3_controls(r: Repo) -> dict:
    """Negative controls proving the verifier setup is not vacuous (signature + commitment paths live)."""
    c = Ctx(r)
    v, j = c.verifier(), c.journal("b3-controls")
    c.run(v, j, c.orig_env[2], c.orig_tx[2], c.norm(c.orig_chain[2]))
    ch, envs, txids, pays = c.rebuilt_chain("controls", upto=2)
    stranger = c.rm._kp("d17-audit-stranger")
    forged = c.sl.sign_envelope(pays[2], [stranger["sk"]])
    ch_f = copy.deepcopy(ch)
    ch_f["txs"][txids[2]]["opreturn_hex"] = c.sl.encode_opreturn(0x14, c.sl.content_addr(forged)).hex()
    ch_m = copy.deepcopy(ch)
    ch_m["txs"][txids[2]]["opreturn_hex"] = c.sl.encode_opreturn(0x14, h32("other commitment")).hex()
    return {
        "forged_signer_same_payload": c.run(v, j, forged, txids[2], ch_f),
        "opreturn_commits_other_object": c.run(v, j, envs[2], txids[2], ch_m),
        "honest_after_controls": c.run(v, j, envs[2], txids[2], ch),
    }


# ----------------------------------------------------------------------------------------------
# B4 probes
# ----------------------------------------------------------------------------------------------
class ManCtx:
    """Owner `id/alice` of the published base fixture with a controlled manifest history."""

    NAME = "id/alice"

    def __init__(self, r: Repo) -> None:
        self.r, self.sl, self.sv = r, r.sl, r.sv
        self.rm = r.mod("build_refusal_matrix")
        self.fx = self.rm._base_invocation_fixture()
        self.reg, self.pol = self.fx["_alice_reg"], self.fx["_alice_owner_pol"]
        self.v = self.sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, operator_min_depth=1,
                                       enforce_schemas=True, require_jsonschema=True)

    def manifest(self, seq: int, sets: dict[str, int]) -> dict:
        return {
            "network": "main", "owner": self.NAME, "seq": seq, "type": "seallink-manifest/1",
            "sets": {k: {"seq": s, "sha256": h32(f"b4 {k} head seq {s}")} for k, s in sets.items()},
        }

    def chain(self, updates: list[tuple[str, dict]]) -> dict:
        """updates = [(label, manifest), ...]: U0 at 749000, then one NAME_UPDATE per further entry."""
        sl, sv = self.sl, self.sv
        ch = copy.deepcopy(self.fx["chain"])
        pin = lambda m: {"m": {"h": sl.content_addr(m), "s": m["seq"]}}  # noqa: E731
        (l0, m0), rest = updates[0], updates[1:]
        extra = [{"txid": h32(f"b4-{lab}"), "confirmed_height": 749000 + 10 * (i + 1), "value": pin(m)} for i, (lab, m) in enumerate(rest)]
        ch["names"][self.NAME] = sv.make_name_history(self.NAME, self.reg, self.pol, pin(m0), first_height=748000,
                                                      update_height=749000, update_txid=h32(f"b4-{l0}"), extra_updates=extra)
        ch.setdefault("manifests", {})
        for _, m in updates:
            ch["manifests"][sl.content_addr(m)] = m
        self.rm.normalize_chain_fixture(ch)
        return ch

    def resolve(self, j, updates) -> dict:
        ch = self.sv.ChainView(self.chain(updates))
        nrec, nerr = self.v.resolve_name(self.NAME, ch)
        if nerr:
            return {"name_error": nerr}
        n0 = len(j.entries)
        man, merr = self.v.resolve_manifest(self.NAME, nrec, {}, ch, j)
        head = next(iter(j.manifest_heads.values()), {})
        return {
            "code": merr, "accepted": merr is None and man is not None, "entries_delta": len(j.entries) - n0,
            "head": {"seq": head.get("seq"), "anchoring_txid_label": self._label(head.get("anchoring_txid"), updates),
                     "sets": {k: v["seq"] for k, v in (head.get("sets") or {}).items()},
                     "removed_sets": head.get("removed_sets", {})},
        }

    LABELS: dict[str, str] = {}

    @classmethod
    def _label(cls, txid, updates):
        for lab, _ in updates:
            cls.LABELS[h32(f"b4-{lab}")] = lab
        return cls.LABELS.get(txid, txid)

    def journal(self, label: str):
        return self.sv.FencedJournal(h32(f"d17-audit-b4-{label}"), chain_scope=("main", GENESIS_MAIN))

    def fork(self, j):
        """Independent copy of a journal (same entries) for alternative futures."""
        return self.sv.FencedJournal.replay_persisted_entries(
            j.journal_id, copy.deepcopy(j.entries), chain_scope=j.chain_scope,
            witness_pos=j.witness_pos, witness_commitment=j.witness_commitment,
        )


def b4_reorg(r: Repo) -> dict:
    c = ManCtx(r)
    M0 = c.manifest(3, {"auth": 3, "card": 1})           # auth present at seq 3
    M1 = c.manifest(4, {"card": 1})                      # owner removes auth -> mark auth=3
    M1b = c.manifest(4, {"card": 2})                     # competing branch: also without auth
    M_readd_eq = c.manifest(4, {"auth": 3, "card": 2})   # re-adds the removed set at seq 3 (<= 3)
    M_readd_gt = c.manifest(4, {"auth": 4, "card": 2})   # re-adds at seq 4 (> 3)
    M_lin = c.manifest(5, {"auth": 3, "card": 2})        # linear successor of the gt re-add, auth back to 3
    A0 = [("U0", M0)]
    A = A0 + [("U1", M1)]
    B = A0 + [("U1b", M1b)]
    C = A0 + [("U1c", M_readd_eq)]
    D = A0 + [("U1d", M_readd_gt)]
    out: dict[str, Any] = {}
    j = c.journal("reorg")
    out["1_U0_initial"] = c.resolve(j, A0)
    out["2_U1_removes_auth"] = c.resolve(j, A)
    out["3_reorg_U1_orphaned_U1b_without_auth"] = c.resolve(j, B)
    jc, jd = c.fork(j), c.fork(j)
    out["4a_reorg_readd_auth_seq3_le_removed"] = c.resolve(jc, C)
    out["4b_reorg_readd_auth_seq4_gt_removed"] = c.resolve(jd, D)
    jlin = c.fork(jd)
    out["5_linear_after_4b_auth_back_to_3"] = c.resolve(jlin, D + [("U2", M_lin)])
    # Same final chain as 4a, but the verifier previously observed the (now orphaned) 4b branch:
    out["6_reorg_U1d_orphaned_final_chain_identical_to_4a"] = c.resolve(jd, C)
    out["order_dependent_verdict_on_identical_chain"] = (
        out["4a_reorg_readd_auth_seq3_le_removed"]["code"] != out["6_reorg_U1d_orphaned_final_chain_identical_to_4a"]["code"]
    )
    # Spec: skip redundant writes only when (seq, manifest_sha256, anchoring_txid) unchanged.
    jr = c.journal("redundant")
    c.resolve(jr, A0)
    out["7_same_manifest_reanchored_by_new_update"] = c.resolve(jr, A0 + [("U1same", M0)])
    return out


def b4_d16_witness(r: Repo) -> dict:
    """draft.16 B4 witness: a previously witnessed head (removed_sets.auth=3) on an orphaned anchor."""
    c = ManCtx(r)
    sl = c.sl
    j = c.journal("d16")
    j.append("manifest-head", {
        "name": c.NAME, "registration": copy.deepcopy(c.reg), "seq": 4,
        "manifest_sha256": h32("previous confirmed manifest"), "anchoring_txid": h32("old branch anchor"),
        "removed_sets": {"auth": 3},
    })
    repl = c.manifest(5, {"card": 1})  # also omits auth
    out = {"replacement_omits_auth": c.resolve(j, [("Urepl", repl)])}
    j2 = c.journal("d16b")
    j2.append("manifest-head", {
        "name": c.NAME, "registration": copy.deepcopy(c.reg), "seq": 4,
        "manifest_sha256": h32("previous confirmed manifest"), "anchoring_txid": h32("old branch anchor"),
        "removed_sets": {"auth": 3},
    })
    out["replacement_readds_auth_seq3"] = c.resolve(j2, [("Urepl3", c.manifest(5, {"auth": 3}))])
    _ = sl
    return out


def b4_login(r: Repo) -> dict:
    """Named SSH login with the fixture's journal (auth nonce only, zero entries)."""
    sv = r.sv
    ai = r.case_inputs("d15-hw-auth-challenge-ssh-ed25519-admit")
    v = sv.Tier1Verifier(pinned_network="main", pinned_genesis=GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True)
    j = sv.FencedJournal.from_dict(ai["journal"])
    before = [e["kind"] for e in j.entries]
    res = v.verify_auth_challenge(ai["challenge"], sv.ChainView(ai["chain"]), j, ai["service_id"], ai.get("manifests"),
                                  auth_proof=ai["auth_proof"])
    out = {
        "login": result(res), "entries_before": before, "entry_kinds_after": [e["kind"] for e in j.entries],
        "manifest_heads_recorded": len(j.manifest_heads),
    }
    # Refused login (wrong auth proof) after manifest resolution: which writes remain?
    ai2 = r.case_inputs("d15-hw-auth-challenge-ssh-ed25519-admit")
    j2 = sv.FencedJournal.from_dict(ai2["journal"])
    bad = copy.deepcopy(ai2["auth_proof"])
    if isinstance(bad, dict) and isinstance(bad.get("proof"), dict) and isinstance(bad["proof"].get("steps"), list) and bad["proof"]["steps"]:
        st = bad["proof"]["steps"][0]
        for k in ("hash", "sibling", "h"):
            if isinstance(st, dict) and isinstance(st.get(k), str):
                st[k] = h32("tampered sibling")
                break
    res2 = v.verify_auth_challenge(ai2["challenge"], sv.ChainView(ai2["chain"]), j2, ai2["service_id"], ai2.get("manifests"),
                                   auth_proof=bad)
    out["refused_login_bad_proof"] = {**result(res2), "entry_kinds_after": [e["kind"] for e in j2.entries]}
    return out


def b4_replay(r: Repo) -> dict:
    c = ManCtx(r)
    j = c.journal("replay")
    M0 = c.manifest(3, {"auth": 3, "card": 1})
    M1 = c.manifest(4, {"card": 1})
    c.resolve(j, [("U0", M0)])
    c.resolve(j, [("U0", M0), ("U1", M1)])
    j2 = c.fork(j)
    k = next(iter(j.manifest_heads))
    # Afterwards on the restarted journal, a reorged branch re-adding auth at seq 3 must still be refused.
    after = c.resolve(j2, [("U0", M0), ("U1x", c.manifest(4, {"auth": 3, "card": 1}))])
    return {
        "continuity_after_replay": j2.check_continuity(),
        "manifest_heads_equal": j2.manifest_heads == j.manifest_heads,
        "removed_sets_after_replay": j2.manifest_heads[k].get("removed_sets"),
        "reorg_readd_auth_seq3_after_restart": after,
    }


PROBES = {
    "b3_hash": b3_hash,
    "b3_same_seq": b3_same_seq,
    "b3_walk": b3_walk,
    "b3_jump": b3_jump,
    "b3_substitute": b3_substitute,
    "b3_fraud_4c": b3_fraud_4c,
    "b3_controls": b3_controls,
    "b4_reorg": b4_reorg,
    "b4_d16_witness": b4_d16_witness,
    "b4_login": b4_login,
    "b4_replay": b4_replay,
}

if __name__ == "__main__":
    main_for(PROBES, __doc__)

#!/usr/bin/env python3
"""
PoC 09 (BLOCKERs & HIGHs): 0x14 Log, TrustedEpochAnchor, Stateful Gatekeeper Deadlock,
Contract Time-Travel, 0x0b(log_seal) Fail-Open, and Federation Config/Origin Bugs.

Reproduces live under `require_jsonschema=True`:
  9A (BLOCKER / SCHEMA): Stateful Gatekeeper (`verify_artifact_ticket`) permanently
      deadlocks (`TICKET_PROOF_INVALID`) on ANY `>= 2` checkpoint advance (`seq >= k + 2`)
      between tickets because closed `schemas/profile-artifact.schema.json:199-289` lacks
      `reorg_prev_*` fields and `verify_artifact_ticket` forwards none.
  9B (BLOCKER / SCHEMA): `TrustedEpochAnchor` design & schema defects:
      - Unbounded `seq` jump (`seq=1 -> seq=999` in 1 hop) because `schemas/log.schema.json:53-70`
        omits `seq` and `_verify_0x14_utxo_chain:8766` returns True without checking `rem`.
      - Warm-handover deadlock (`L0` terminal anchor -> `L1` -> warm `L2` -> `CHAIN_FRAME_INVALID`
        at `8314-8345`).
      - Non-terminal anchor breaks subsequent handover (`8214-8216`).
      - Malformed `log_ctx["trusted_epoch_anchor"]` crashes with `KeyError` at `8050`.
  9C (HIGH): Reorg + consecutive increment (`ex_head_orphaned and seq == max_seq + 1`)
      skips `prev_checkpoint_id`, `cumulative_entries_count`, and `checkpoints_peaks[]`
      checks (`9066-9095`), admitting forged `checkpoints_root` history and wiping
      `checkpoints_peaks = []` (`9254`).
  9D (HIGH): `window_only` contract-bound grant time-travels assent freshness (`72h` TTL)
      via unverified arbitrary historical `proof_path[0]["issuance_txid"]` (`12935-12943`).
  9E (HIGH): `0x0b(role="log_seal")` freeze fails open (`ADMIT`) when `cp:1`'s spending
      txid is absent from `chain.txs` (`9197-9202`), allowing pre-freeze revocation rollback.
  9F (HIGH + MEDIUM): `verify_federation_disclosure` fails open (`ADMIT`) on missing
      `policy["runtime_config_sha256"]` when bound contract pins `config_sha256` (`15635-15638`),
      AND confuses recipient `peer_ctx["origin_bundle"]` with non-origin issuer (`15547-15549`).
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
NOW = 1800000000
FAKE_SIG = (b"\x30\x44\x02\x20" + b"\x01" * 32 + b"\x02\x20" + b"\x02" * 32 + b"\x01").hex()


def _h(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _base_chain(tip_h: int = 750500) -> dict:
    tip_hash = _h(f"poc9-tip-{tip_h}")
    return {
        "network": "main",
        "genesis": GENESIS,
        "node_reachable": True,
        "in_ibd": False,
        "txindex": True,
        "tip_height": tip_h,
        "best_header_height": tip_h,
        "tip_hash": tip_hash,
        "tip_header_time": NOW - 60,
        "tip_median_time_past": NOW - 300,
        "tip_first_sight": NOW - 30,
        "now": NOW,
        "clock_watermark": NOW - 10,
        "credible_utc_interval": [NOW - 60, NOW + 60],
        "comparison_peers": [{"id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": tip_hash}],
        "observation_bracket": {
            "attempts": 1,
            "consistent": True,
            "start": {"hash": tip_hash, "height": tip_h, "now": NOW},
            "end": {"hash": tip_hash, "height": tip_h, "now": NOW},
            "pre_effect_rechecked": True,
        },
        "rebracket_tip": {"hash": tip_hash, "height": tip_h, "header_time": NOW - 60, "first_sight": NOW - 30, "now": NOW},
        "blocks": {tip_hash: tip_h},
        "block_times": {str(tip_h): NOW - 300},
        "txs": {},
        "names": {},
        "name_registrations": {},
        "manifests": {},
    }


def _sign(payload: dict, sk: bytes) -> dict:
    pk = sl.xonly_pubkey(sk)
    return {
        "payload": payload,
        "signatures": {
            "policy": {"m": 1, "pks": [pk]},
            "sigs": [{"pk": pk, "sig": sl.schnorr_sign(sl.signing_digest(payload), sk)}],
        },
    }


def _attach_blocks(ch: dict) -> None:
    for tx in ch["txs"].values():
        h = tx.get("confirmed_height")
        if h is not None and "block_hash" not in tx:
            bh = _h(f"poc9-blk-{h}")
            tx["block_hash"] = bh
            ch["blocks"][bh] = h
            ch.setdefault("block_times", {})[str(h)] = NOW - (ch["tip_height"] - h) * 600
    for lins in ch.get("name_registrations", {}).values():
        for rec in lins:
            for u in rec.get("updates", []):
                h = u.get("confirmed_height")
                if h is not None and "block_hash" not in u:
                    bh = _h(f"poc9-blk-{h}")
                    u["block_hash"] = bh
                    ch["blocks"][bh] = h


def _build_log_env(prefix: str, role: str, n_cps: int, *, terminal_last: bool = False, handover_pol: dict | None = None, pred_lid: str | None = None, pred_dr: str | None = None, gen_op: dict | None = None, gen_seal_sk: bytes | None = None, ch: dict | None = None, issuer_bundle: dict | None = None, start_h: int = 750100) -> dict:
    if ch is None:
        ch = _base_chain(750500)
    if issuer_bundle is None:
        own_sk = sl.deterministic_privkey(f"{prefix}-own")
        own_pol = {"kind": "key", "pk": sl.compressed_pubkey(own_sk)}
        role_sk = sl.deterministic_privkey(f"{prefix}-{role}")
        role_pk = sl.xonly_pubkey(role_sk)
        reg = {"txid": _h(f"{prefix}-reg"), "vout": 0}
        name = f"id/{prefix}"
        issuer_pin = {"name": name, "registration": reg, "owner_policy": own_pol, "role_policy": {"m": 1, "pks": [role_pk]}}
        nh = sv.make_name_history(name, reg, own_pol, {"link": {role: role_pk}}, first_height=749800, update_height=749900, update_txid=_h(f"{prefix}-upd0"))
        ch["names"][name] = nh
        ch["name_registrations"][name] = [nh]
        issuer_bundle = {"name": name, "reg": reg, "own_pol": own_pol, "role_sk": role_sk, "role_pk": role_pk, "pin": issuer_pin, "upd0_txid": _h(f"{prefix}-upd0")}
    else:
        issuer_pin = issuer_bundle["pin"]
        role_sk = issuer_bundle["role_sk"]

    seal_sk = gen_seal_sk or sl.deterministic_privkey(f"{prefix}-seal")
    seal_cpk = sl.compressed_pubkey(seal_sk)
    seal_pol = {"kind": "key", "pk": seal_cpk}
    seal_spk = sl.compile_script_policy(seal_pol)[0].hex()

    if gen_op is None:
        f_txid = _h(f"{prefix}-fund")
        g_txid = _h(f"{prefix}-gen")
        gen_op = {"txid": g_txid, "vout": 0}
        ch["txs"][f_txid] = {"confirmed_height": start_h - 20, "in_mempool": False, "inputs": [], "outputs": {"0": {"script_pubkey_hex": seal_spk, "spent_by_txid": g_txid}}}
        ch["txs"][g_txid] = {
            "confirmed_height": start_h - 10, "in_mempool": False,
            "inputs": [{"prev_txid": f_txid, "prev_vout": 0, "script_sig_hex": "", "witness": [FAKE_SIG, seal_cpk]}],
            "outputs": {"0": {"script_pubkey_hex": seal_spk}},
        }

    log_id = sl.compute_log_id("main", GENESIS, role, issuer_pin["name"], issuer_pin["registration"], gen_op, predecessor_log_id=pred_lid, predecessor_terminal_denials_root=pred_dr)
    cps = []
    cp_txids = []
    cp_leaves: list[bytes] = []
    prev_op = gen_op
    prev_oid: str | None = None
    cum = 0

    for seq in range(1, n_cps + 1):
        is_term = terminal_last and (seq == n_cps)
        cp_root = sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(cp_leaves).hex()
        p: dict = {
            "type": "seallink-log-checkpoint/1",
            "network": "main",
            "genesis": GENESIS,
            "issuer": issuer_pin,
            "role": role,
            "log_id": log_id,
            "genesis_seal_outpoint": gen_op,
            "seq": seq,
            "prev_log_outpoint": prev_op,
            "batch_root": sl.EMPTY_BATCH_ROOT,
            "batch_count": 0,
            "cumulative_entries_count": cum,
            "denials_root": pred_dr if pred_dr is not None else sl.SMT_EMPTY_ROOT,
            "checkpoints_root": cp_root,
            "terminal": is_term,
        }
        if seq > 1:
            p["prev_checkpoint_id"] = prev_oid
        if pred_lid is not None:
            p["predecessor_log_id"] = pred_lid
            if seq == 1:
                p["predecessor_terminal_denials_root"] = pred_dr
        if not is_term:
            p["next_log_policy"] = seal_pol
            p["next_log_vout"] = 1
        elif handover_pol is not None:
            p["handover_next_policy"] = handover_pol
            p["handover_next_vout"] = 1

        env = _sign(p, role_sk)
        txid = _h(f"{prefix}-cp-{seq}")
        opret = sl.encode_opreturn(0x14, sl.content_addr(env)).hex()
        v1_spk = sl.P2A_SCRIPTPUBKEY.hex() if (is_term and handover_pol is None) else (sl.compile_script_policy(handover_pol)[0].hex() if is_term else seal_spk)
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = txid
        ch["txs"][txid] = {
            "confirmed_height": start_h + seq * 10,
            "in_mempool": False,
            "inputs": [{"prev_txid": prev_op["txid"], "prev_vout": prev_op["vout"], "script_sig_hex": "", "witness": [FAKE_SIG, seal_cpk]}],
            "outputs": {"0": {"script_pubkey_hex": opret}, "1": {"script_pubkey_hex": v1_spk}},
            "opreturn_hex": opret,
            "opreturns": [{"script_pubkey_hex": opret, "value_sat": 0}],
        }
        cps.append(env)
        cp_txids.append(txid)
        cp_leaves.append(sl.ckpt_leaf(seq, sl.checkpoint_state_id(p)))
        prev_op = {"txid": txid, "vout": 1}
        prev_oid = sl.checkpoint_state_id(p)

    _attach_blocks(ch)
    return {"ch": ch, "issuer": issuer_bundle, "log_id": log_id, "gen_op": gen_op, "seal_sk": seal_sk, "seal_pol": seal_pol, "seal_spk": seal_spk, "cps": cps, "cp_txids": cp_txids, "cp_leaves": cp_leaves}


def poc_9a_stateful_gatekeeper_deadlock_on_seq_jump() -> None:
    print("=== PoC 9A: Stateful Gatekeeper Permanent Deadlock on >=2 Checkpoint Advance ===")
    # Build a release log with 3 checkpoints (cp1 has release R1; cp2 empty; cp3 has release R2)
    ch = _base_chain(750500)
    own_sk = sl.deterministic_privkey("poc9a-own")
    own_pol = {"kind": "key", "pk": sl.compressed_pubkey(own_sk)}
    rel_sk = sl.deterministic_privkey("poc9a-rel")
    rel_pk = sl.xonly_pubkey(rel_sk)
    reg = {"txid": _h("poc9a-reg"), "vout": 0}
    issuer_pin = {"name": "id/rel-op", "registration": reg, "owner_policy": own_pol, "role_policy": {"m": 1, "pks": [rel_pk]}}
    nh = sv.make_name_history("id/rel-op", reg, own_pol, {"link": {"release": rel_pk}}, first_height=749800, update_height=749900)
    ch["names"]["id/rel-op"] = nh
    ch["name_registrations"]["id/rel-op"] = [nh]

    seal_sk = sl.deterministic_privkey("poc9a-seal")
    seal_cpk = sl.compressed_pubkey(seal_sk)
    seal_pol = {"kind": "key", "pk": seal_cpk}
    seal_spk = sl.compile_script_policy(seal_pol)[0].hex()
    f_tx, g_tx = _h("poc9a-f"), _h("poc9a-g")
    gen_op = {"txid": g_tx, "vout": 0}
    log_id = sl.compute_log_id("main", GENESIS, "release", "id/rel-op", reg, gen_op)
    ch["txs"][f_tx] = {"confirmed_height": 750000, "in_mempool": False, "inputs": [], "outputs": {"0": {"script_pubkey_hex": seal_spk, "spent_by_txid": g_tx}}}
    ch["txs"][g_tx] = {"confirmed_height": 750010, "in_mempool": False, "inputs": [{"prev_txid": f_tx, "prev_vout": 0, "script_sig_hex": "", "witness": [FAKE_SIG, seal_cpk]}], "outputs": {"0": {"script_pubkey_hex": seal_spk}}}

    def _make_release(rseq: int, ver: str, digest_hex: str) -> tuple[dict, str]:
        tid_art = sl.tagged_hash("seallink-artifact-id/1", sl.jcs_encode({"digest": digest_hex, "scheme": "sha256"})).hex()
        env = _sign(
            {
                "type": "seallink-release/1",
                "network": "main",
                "genesis": GENESIS,
                "issuer": issuer_pin,
                "product_id": "works.relux/poc-app",
                "release_seq": rseq,
                "version_str": ver,
                "released_at": NOW - 1000,
                "target_sha256": tid_art,
                "artifact_identity": {"scheme": "sha256", "digest": digest_hex},
                "lifecycle": "log_tracked",
                "log_id": log_id,
            },
            rel_sk,
        )
        return env, tid_art

    d1, d2 = _h("art-v1"), _h("art-v2")
    rel1, tgt1 = _make_release(1, "1.0.0", d1)
    rel2, tgt2 = _make_release(2, "1.0.1", d2)
    l1_item = sl.log_entry_digest(0x01, sl.content_addr(rel1))
    broot1, bproofs1 = sl.build_merkle_tree([l1_item])
    l2_item = sl.log_entry_digest(0x01, sl.content_addr(rel2))
    broot3, bproofs3 = sl.build_merkle_tree([l2_item])

    # Build cp1 (contains rel1), cp2 (empty), cp3 (contains rel2)
    cp_envs, cp_tids, cp_leaves = [], [], []
    prev_op = gen_op
    prev_sid = None
    for seq, (br, bc, cum) in ((1, (broot1, 1, 1)), (2, (sl.EMPTY_BATCH_ROOT, 0, 1)), (3, (broot3, 1, 2))):
        p = {
            "type": "seallink-log-checkpoint/1",
            "network": "main",
            "genesis": GENESIS,
            "issuer": issuer_pin,
            "role": "release",
            "log_id": log_id,
            "genesis_seal_outpoint": gen_op,
            "seq": seq,
            "prev_log_outpoint": prev_op,
            "batch_root": br,
            "batch_count": bc,
            "cumulative_entries_count": cum,
            "denials_root": sl.SMT_EMPTY_ROOT,
            "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT if seq == 1 else sl.rfc9162_mth(cp_leaves).hex(),
            "terminal": False,
            "next_log_policy": seal_pol,
            "next_log_vout": 1,
        }
        if prev_sid is not None:
            p["prev_checkpoint_id"] = prev_sid
        env = _sign(p, rel_sk)
        tid = _h(f"poc9a-cp-{seq}")
        opret = sl.encode_opreturn(0x14, sl.content_addr(env)).hex()
        ch["txs"][prev_op["txid"]]["outputs"][str(prev_op["vout"])]["spent_by_txid"] = tid
        ch["txs"][tid] = {
            "confirmed_height": 750050 + seq * 10,
            "in_mempool": False,
            "inputs": [{"prev_txid": prev_op["txid"], "prev_vout": prev_op["vout"], "script_sig_hex": "", "witness": [FAKE_SIG, seal_cpk]}],
            "outputs": {"0": {"script_pubkey_hex": opret}, "1": {"script_pubkey_hex": seal_spk}},
            "opreturn_hex": opret,
            "opreturns": [{"script_pubkey_hex": opret, "value_sat": 0}],
        }
        cp_envs.append(env)
        cp_tids.append(tid)
        cp_leaves.append(sl.ckpt_leaf(seq, sl.checkpoint_state_id(p)))
        prev_op = {"txid": tid, "vout": 1}
        prev_sid = sl.checkpoint_state_id(p)
    _attach_blocks(ch)

    # Snapshot at T1 (only cp1 mined -> cp1:1 unspent!) vs T2 (cp1->cp2->cp3 mined -> cp3:1 unspent!)
    ch_t1 = copy.deepcopy(ch)
    ch_t1["txs"][cp_tids[0]]["outputs"]["1"].pop("spent_by_txid", None)
    del ch_t1["txs"][cp_tids[1]]
    del ch_t1["txs"][cp_tids[2]]

    def _make_ticket(rel_env: dict, tgt: str, digest_hex: str, cp_env: dict, cp_tid: str, bproof: dict) -> dict:
        rid = sl.object_id(rel_env["payload"])
        return {
            "type": "seallink-ticket/1",
            "network": "main",
            "genesis": GENESIS,
            "target_sha256": tgt,
            "artifact_identity": {"scheme": "sha256", "digest": digest_hex},
            "release": rel_env,
            "release_checkpoint": cp_env,
            "release_checkpoint_txid": cp_tid,
            "release_batch_proof": bproof,
            "release_head_checkpoint": cp_env,
            "release_head_checkpoint_txid": cp_tid,
            "release_smt_proof": sl.smt_prove({}, f"rel:{rid}|*"),
            "notarizations": [],
        }

    t1 = _make_ticket(rel1, tgt1, d1, cp_envs[0], cp_tids[0], bproofs1[l1_item])
    t2 = _make_ticket(rel2, tgt2, d2, cp_envs[2], cp_tids[2], bproofs3[l2_item])
    policy = {
        "allow_reinstatement": False,
        "bootstrap_expires_at": NOW + 3600,
        "mode": "standard",
        "quorum_m": 0,
        "required_claims": [],
        "trusted_notaries": [],
        "trusted_release_issuers": [
            {
                "allowed_product_prefixes": ["works.relux/"],
                "issuer_pin": {"name": "id/rel-op", "registration": reg, "owner_policy": own_pol},
                "log_id": log_id,
            }
        ],
        "require_release": True,
    }

    v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})
    # 1. Ticket 2 stateless -> ADMIT!
    r_stateless = v.verify_artifact_ticket(t2, policy, sv.ChainView(ch))
    # 2. Ticket 1 stateful (writes log-head max_seq=1) -> ADMIT!
    j = sv.FencedJournal(_h("poc9a-j"), chain_scope=("main", GENESIS))
    r_t1 = v.verify_artifact_ticket(t1, policy, sv.ChainView(ch_t1), journal=j)
    # 3. Ticket 2 stateful (same journal, seq=3 > max_seq+1=2, ZERO reorg!) -> PERMANENT DEADLOCK!
    r_t2_stateful = v.verify_artifact_ticket(t2, policy, sv.ChainView(ch), journal=j)

    print(f"  Ticket 2 (seq=3) stateless             : {r_stateless.verdict} / {r_stateless.refusal_code}")
    print(f"  Ticket 1 (seq=1) stateful (journal)    : {r_t1.verdict} / {r_t1.refusal_code} (persisted log-head max_seq={j.log_heads[log_id]['max_seq']})")
    print(f"  Ticket 2 (seq=3) stateful (same journal): {r_t2_stateful.verdict} / {r_t2_stateful.refusal_code} (PERMANENT DEADLOCK!)")
    assert r_stateless.verdict == "ADMIT" and r_t1.verdict == "ADMIT"
    assert r_t2_stateful.verdict == "REFUSE" and r_t2_stateful.refusal_code == "TICKET_PROOF_INVALID"
    print("  CONFIRMED: Stateful Gatekeeper permanently deadlocks on any >=2 checkpoint advance!\n")


def poc_9b_trusted_epoch_anchor_defects() -> None:
    print("=== PoC 9B: TrustedEpochAnchor Unbounded seq Jump, Warm-Handover Deadlock, Non-Terminal Deadlock & KeyError ===")
    v = sv.Tier1Verifier(require_jsonschema=True)

    # 9B-i: Unbounded seq jump (seq=1 -> seq=999 in 1 hop spending anchor.checkpoint_txid:1)!
    e0 = _build_log_env("poc9b1", "notary", 1, start_h=750100)
    ch = e0["ch"]
    cp1 = e0["cps"][0]
    cp1_tx = e0["cp_txids"][0]
    anchor_l0_cp1 = {
        "log_id": e0["log_id"],
        "issuer_name": e0["issuer"]["name"],
        "issuer_registration": e0["issuer"]["reg"],
        "genesis_seal_outpoint": e0["gen_op"],
        "checkpoint_state_id": sl.checkpoint_state_id(cp1["payload"]),
        "checkpoint_txid": cp1_tx,
        "denials_root": sl.SMT_EMPTY_ROOT,
    }
    p999 = copy.deepcopy(cp1["payload"])
    p999["seq"] = 999
    p999["prev_log_outpoint"] = {"txid": cp1_tx, "vout": 1}
    p999["prev_checkpoint_id"] = sl.checkpoint_state_id(cp1["payload"])
    p999["checkpoints_root"] = _h("arbitrary-root-for-seq-999")
    cp999 = _sign(p999, e0["issuer"]["role_sk"])
    tx999 = _h("poc9b1-cp-999")
    op999 = sl.encode_opreturn(0x14, sl.content_addr(cp999)).hex()
    ch["txs"][cp1_tx]["outputs"]["1"]["spent_by_txid"] = tx999
    ch["txs"][tx999] = {
        "confirmed_height": 750150, "in_mempool": False,
        "inputs": [{"prev_txid": cp1_tx, "prev_vout": 1, "script_sig_hex": "", "witness": [FAKE_SIG, sl.compressed_pubkey(e0["seal_sk"])]}],
        "outputs": {"0": {"script_pubkey_hex": op999}, "1": {"script_pubkey_hex": e0["seal_spk"]}},
        "opreturn_hex": op999, "opreturns": [{"script_pubkey_hex": op999, "value_sat": 0}],
    }
    _attach_blocks(ch)

    r_no_anc = v.verify_log_checkpoint(cp999, tx999, sv.ChainView(ch))
    r_with_anc = v.verify_log_checkpoint(cp999, tx999, sv.ChainView(ch), trusted_epoch_anchor=anchor_l0_cp1)
    print(f"  9B-i  1-hop seq=1 -> seq=999 without anchor : {r_no_anc.verdict} / {r_no_anc.refusal_code}")
    print(f"  9B-i  1-hop seq=1 -> seq=999 WITH anchor    : {r_with_anc.verdict} / {r_with_anc.refusal_code} (UNBOUNDED SEQ JUMP!)")
    assert r_no_anc.verdict == "REFUSE" and r_with_anc.verdict == "ADMIT"

    # 9B-ii & 9B-iii: Build L0(seq=1, seq=2 terminal) -> L1(seq=1 terminal) -> L2(seq=1)
    s1_sk = sl.deterministic_privkey("poc9b2-s1")
    s1_pol = {"kind": "key", "pk": sl.compressed_pubkey(s1_sk)}
    s2_sk = sl.deterministic_privkey("poc9b2-s2")
    s2_pol = {"kind": "key", "pk": sl.compressed_pubkey(s2_sk)}
    l0 = _build_log_env("poc9b2", "notary", 2, terminal_last=True, handover_pol=s1_pol, start_h=750050)
    l1 = _build_log_env("poc9b2-l1", "notary", 1, terminal_last=True, handover_pol=s2_pol, pred_lid=l0["log_id"], pred_dr=sl.SMT_EMPTY_ROOT, gen_op={"txid": l0["cp_txids"][1], "vout": 1}, gen_seal_sk=s1_sk, ch=l0["ch"], issuer_bundle=l0["issuer"], start_h=750120)
    l2 = _build_log_env("poc9b2-l2", "notary", 1, terminal_last=False, pred_lid=l1["log_id"], pred_dr=sl.SMT_EMPTY_ROOT, gen_op={"txid": l1["cp_txids"][0], "vout": 1}, gen_seal_sk=s2_sk, ch=l0["ch"], issuer_bundle=l0["issuer"], start_h=750200)
    ch2 = l0["ch"]

    anc_l0_term = {
        "log_id": l0["log_id"],
        "issuer_name": l0["issuer"]["name"],
        "issuer_registration": l0["issuer"]["reg"],
        "genesis_seal_outpoint": l0["gen_op"],
        "checkpoint_state_id": sl.checkpoint_state_id(l0["cps"][1]["payload"]),
        "checkpoint_txid": l0["cp_txids"][1],
        "denials_root": sl.SMT_EMPTY_ROOT,
    }
    anc_l0_nonterm = {
        "log_id": l0["log_id"],
        "issuer_name": l0["issuer"]["name"],
        "issuer_registration": l0["issuer"]["reg"],
        "genesis_seal_outpoint": l0["gen_op"],
        "checkpoint_state_id": sl.checkpoint_state_id(l0["cps"][0]["payload"]),
        "checkpoint_txid": l0["cp_txids"][0],
        "denials_root": sl.SMT_EMPTY_ROOT,
    }
    # 9B-ii: Warm handover L0(terminal anchor) -> L1 (persisted in j) -> warm L2 (predecessor_chain=None)!
    ch2_l1 = copy.deepcopy(ch2)
    ch2_l1["txs"][l1["cp_txids"][0]]["outputs"]["1"].pop("spent_by_txid", None)
    del ch2_l1["txs"][l2["cp_txids"][0]]
    j_warm = sv.FencedJournal(_h("poc9b-warm"), chain_scope=("main", GENESIS))
    r_l1 = v.verify_log_checkpoint(l1["cps"][0], l1["cp_txids"][0], sv.ChainView(ch2_l1), journal=j_warm, trusted_epoch_anchor=anc_l0_term)
    r_l2_warm = v.verify_log_checkpoint(l2["cps"][0], l2["cp_txids"][0], sv.ChainView(ch2), journal=j_warm, trusted_epoch_anchor=anc_l0_term)
    print(f"  9B-ii Warm L1 (with L0 terminal anchor)     : {r_l1.verdict} (L0 in journal={l0['log_id'] in j_warm.log_heads}, L1 in journal={l1['log_id'] in j_warm.log_heads})")
    print(f"  9B-ii Warm L2 (same journal + same anchor)  : {r_l2_warm.verdict} / {r_l2_warm.refusal_code} (WARM-HANDOVER DEADLOCK!)")
    assert r_l1.verdict == "ADMIT" and r_l2_warm.verdict == "REFUSE" and r_l2_warm.refusal_code == "CHAIN_FRAME_INVALID"

    # 9B-iii: Non-terminal anchor L0(seq=1) breaks L1 handover even when full predecessor_chain=[L0(seq=2)] is given!
    pred_chain_l0 = [{"checkpoint": l0["cps"][1], "checkpoint_txid": l0["cp_txids"][1]}]
    r_l1_cold = v.verify_log_checkpoint(l1["cps"][0], l1["cp_txids"][0], sv.ChainView(ch2_l1), predecessor_chain=pred_chain_l0)
    r_l1_nonterm = v.verify_log_checkpoint(l1["cps"][0], l1["cp_txids"][0], sv.ChainView(ch2_l1), predecessor_chain=pred_chain_l0, trusted_epoch_anchor=anc_l0_nonterm)
    print(f"  9B-iii L1 handover without anchor           : {r_l1_cold.verdict}")
    print(f"  9B-iii L1 handover with non-terminal L0(s=1): {r_l1_nonterm.verdict} / {r_l1_nonterm.refusal_code} (NON-TERMINAL ANCHOR DEADLOCK!)")
    assert r_l1_cold.verdict == "ADMIT" and r_l1_nonterm.verdict == "REFUSE"

    # 9B-iv: Malformed trusted_epoch_anchor in untrusted log_ctx raises unhandled KeyError at line 8050!
    got_ke = False
    try:
        v._validate_trusted_epoch_anchor({"issuer_name": "id/x", "issuer_registration": {"txid": "00" * 32, "vout": 0}}, "cred", {"name": "id/x", "registration": {"txid": "00" * 32, "vout": 0}})
    except KeyError:
        got_ke = True
    print(f"  9B-iv Malformed anchor -> KeyError at :8050 : {got_ke}")
    assert got_ke
    print("  CONFIRMED: All 4 TrustedEpochAnchor defects reproduced live!\n")


def poc_9c_reorg_consecutive_increment_fraud_bypass() -> None:
    print("=== PoC 9C: Reorg + Consecutive Increment Bypasses Fraud Checks & Wipes checkpoints_peaks ===")
    e = _build_log_env("poc9c", "notary", 3, start_h=750100)
    ch = e["ch"]
    v = sv.Tier1Verifier(require_jsonschema=True)
    j = sv.FencedJournal(_h("poc9c-j"), chain_scope=("main", GENESIS))

    # Persist honest cp1 -> cp2 -> cp3 into journal
    for i in range(3):
        ch_step = copy.deepcopy(ch)
        ch_step["txs"][e["cp_txids"][i]]["outputs"]["1"].pop("spent_by_txid", None)
        for j_idx in range(i + 1, 3):
            ch_step["txs"].pop(e["cp_txids"][j_idx], None)
        r = v.verify_log_checkpoint(e["cps"][i], e["cp_txids"][i], sv.ChainView(ch_step), journal=j)
        assert r.verdict == "ADMIT"
    peaks_before = list(j.log_heads[e["log_id"]].get("checkpoints_peaks", []))

    # 1-block reorg changes cp3's block_hash (same checkpoint_state_id!)
    ch_reorg = copy.deepcopy(ch)
    old_bh3 = ch_reorg["txs"][e["cp_txids"][2]]["block_hash"]
    new_bh3 = _h("poc9c-reorged-blk-3")
    ch_reorg["blocks"].pop(old_bh3, None)
    ch_reorg["blocks"][new_bh3] = ch_reorg["txs"][e["cp_txids"][2]]["confirmed_height"]
    ch_reorg["txs"][e["cp_txids"][2]]["block_hash"] = new_bh3

    # Dishonest cp4 (seq=4) forges prev_checkpoint_id, cumulative_entries_count=999999, AND rewrites leaves 1 & 2!
    cp3_sid = sl.checkpoint_state_id(e["cps"][2]["payload"])
    forged_leaves = [bytes.fromhex(_h("forged-leaf-1")), bytes.fromhex(_h("forged-leaf-2")), sl.ckpt_leaf(3, cp3_sid)]
    forged_root = sl.rfc9162_mth(forged_leaves).hex()
    rp_proof = sl.rfc9162_inclusion_proof(forged_leaves, 2)
    p4 = {
        "type": "seallink-log-checkpoint/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": e["issuer"]["pin"],
        "role": "notary",
        "log_id": e["log_id"],
        "genesis_seal_outpoint": e["gen_op"],
        "seq": 4,
        "prev_log_outpoint": {"txid": e["cp_txids"][2], "vout": 1},
        "prev_checkpoint_id": _h("COMPLETELY-FORGED-PREV-ID"),
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "batch_count": 0,
        "cumulative_entries_count": 999999,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "checkpoints_root": forged_root,
        "terminal": False,
        "next_log_policy": e["seal_pol"],
        "next_log_vout": 1,
    }
    cp4 = _sign(p4, e["issuer"]["role_sk"])
    tx4 = _h("poc9c-cp4-forged")
    op4 = sl.encode_opreturn(0x14, sl.content_addr(cp4)).hex()
    ch_reorg["txs"][e["cp_txids"][2]]["outputs"]["1"]["spent_by_txid"] = tx4
    ch_reorg["txs"][tx4] = {
        "confirmed_height": 750150, "in_mempool": False,
        "inputs": [{"prev_txid": e["cp_txids"][2], "prev_vout": 1, "script_sig_hex": "", "witness": [FAKE_SIG, sl.compressed_pubkey(e["seal_sk"])]}],
        "outputs": {"0": {"script_pubkey_hex": op4}, "1": {"script_pubkey_hex": e["seal_spk"]}},
        "opreturn_hex": op4, "opreturns": [{"script_pubkey_hex": op4, "value_sat": 0}],
    }
    _attach_blocks(ch_reorg)

    r4 = v.verify_log_checkpoint(
        cp4, tx4, sv.ChainView(ch_reorg), journal=j,
        reorg_prev_checkpoint=e["cps"][2], reorg_prev_checkpoint_txid=e["cp_txids"][2], reorg_prev_checkpoints_proof=rp_proof,
    )
    peaks_after = list(j.log_heads[e["log_id"]].get("checkpoints_peaks", []))
    print(f"  Honest cp3 persisted checkpoints_peaks count : {len(peaks_before)}")
    print(f"  Forged cp4 after 1-blk reorg on cp3          : {r4.verdict} (expected REFUSE/LOG_COMPROMISED!)")
    print(f"  Persisted checkpoints_peaks after cp4        : {peaks_after} (WIPED!)")
    assert len(peaks_before) > 0 and r4.verdict == "ADMIT" and peaks_after == []
    print("  CONFIRMED: 1-block reorg on seq=k bypasses incremental fraud checks and wipes checkpoints_peaks!\n")


def poc_9d_window_only_contract_assent_time_travel() -> None:
    print("=== PoC 9D: window_only Contract Assent Time-Travel Bypass via Unverified proof_path[0].issuance_txid ===")
    sec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    base = copy.deepcopy(next(c for c in sec["cases"] if c["id"] == "d7-b10-issuance-prep-without-assent-addrs-admit")["inputs"])
    # Check what action/contract d7-b10 uses, or construct clean agent/brief window_only invocation bound to an expired contract!
    # Adapt d7-b10's grant to window_only + agent/brief (require_seal: false) and expire assents by 10 days!
    ch = base["chain"]
    inv = base["invocation"]
    bundle = base["bundle"]
    ex_cfg = copy.deepcopy(base["executor_cfg"])
    # Make executor support agent/brief with allow_window_only=True
    v = sv.Tier1Verifier(require_jsonschema=True, allow_window_only=True)

    # Check if we can build a tiny self-contained agent/brief window_only contract-bound invocation!
    alice_own_sk = sl.deterministic_privkey("poc9d-alice-own")
    alice_own_pol = {"kind": "key", "pk": sl.compressed_pubkey(alice_own_sk)}
    alice_g_sk = sl.deterministic_privkey("poc9d-alice-grant")
    alice_g_pk = sl.xonly_pubkey(alice_g_sk)
    alice_reg = {"txid": _h("poc9d-alice-reg"), "vout": 0}

    bob_own_sk = sl.deterministic_privkey("poc9d-bob-own")
    bob_own_pol = {"kind": "key", "pk": sl.compressed_pubkey(bob_own_sk)}
    bob_g_sk = sl.deterministic_privkey("poc9d-bob-grant")
    bob_g_pk = sl.xonly_pubkey(bob_g_sk)
    bob_reg = {"txid": _h("poc9d-bob-reg"), "vout": 0}

    agent_sk = sl.deterministic_privkey("poc9d-agent")
    agent_pk = sl.xonly_pubkey(agent_sk)
    rcpt_sk = sl.deterministic_privkey("poc9d-rcpt")
    rcpt_pk = sl.xonly_pubkey(rcpt_sk)
    ex_own_sk = sl.deterministic_privkey("poc9d-ex-own")
    ex_own_pol = {"kind": "key", "pk": sl.compressed_pubkey(ex_own_sk)}
    ex_reg = {"txid": _h("poc9d-ex-reg"), "vout": 0}

    ch9d = _base_chain(750500)
    ex_man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/station",
        "seq": 1,
        "service": {"service_type": "agent", "actions": ["agent/brief"], "receipt_key": rcpt_pk, "endpoint": "https://station.example"},
    }
    ex_man_h = sl.sha256(sl.jcs_encode(ex_man)).hex()
    ch9d["manifests"][ex_man_h] = ex_man

    nh_a = sv.make_name_history("id/alice9d", alice_reg, alice_own_pol, {"link": {"grant": alice_g_pk}}, first_height=740000, update_height=740100)
    nh_b = sv.make_name_history("id/bob9d", bob_reg, bob_own_pol, {"link": {"grant": bob_g_pk}}, first_height=740000, update_height=740100)
    nh_e = sv.make_name_history("id/station", ex_reg, ex_own_pol, {"m": {"h": ex_man_h, "s": 1}}, first_height=740000, update_height=740100)
    for nm, nh in (("id/alice9d", nh_a), ("id/bob9d", nh_b), ("id/station", nh_e)):
        ch9d["names"][nm] = nh
        ch9d["name_registrations"][nm] = [nh]

    # Arbitrary historical confirmed transaction from 10 days ago (completely unrelated to this grant/contract!)
    old_t = NOW - 10 * 86400
    old_txid = _h("poc9d-unrelated-ancient-tx")
    bh_old = _h("poc9d-blk-748000")
    ch9d["blocks"][bh_old] = 748000
    ch9d["block_times"]["748000"] = old_t + 100
    ch9d["txs"][old_txid] = {"confirmed_height": 748000, "block_hash": bh_old, "block_time": old_t + 100, "in_mempool": False, "inputs": [], "outputs": {"0": {"script_pubkey_hex": "0014" + "11" * 20}}}
    _attach_blocks(ch9d)

    # Add an unspent contract seal so contract passes seal liveness cleanly
    c_seal_sk_a = sl.deterministic_privkey("poc9d-cseal-a")
    c_seal_sk_b = sl.deterministic_privkey("poc9d-cseal-b")
    c_seal_pol = {"kind": "branch", "template": "either_of_2", "keys": sl.canonical_branch_pair(sl.compressed_pubkey(c_seal_sk_a), sl.compressed_pubkey(c_seal_sk_b))}
    c_seal_spk = sl.compile_script_policy(c_seal_pol)[0].hex()
    c_seal_cpk_a = sl.compressed_pubkey(c_seal_sk_a)
    c_seal_in_spk = sl.compile_script_policy({"kind": "key", "pk": c_seal_cpk_a})[0].hex()
    c_seal_txid = _h("poc9d-cseal-tx")
    ch9d["txs"][c_seal_txid] = {
        "confirmed_height": 748000, "block_hash": bh_old, "in_mempool": False,
        "inputs": [{"prev_txid": _h("poc9d-cseal-fund"), "prev_vout": 0, "script_sig_hex": "", "prevout_script_pubkey_hex": c_seal_in_spk, "witness": [FAKE_SIG, c_seal_cpk_a]}],
        "outputs": {"0": {"script_pubkey_hex": c_seal_spk}},
    }

    # Contract + two assents that EXPIRED 10 days ago (issued_at = old_t, expires_at = old_t + 3600 << NOW!)
    cl_salt = "11" * 32
    cap_brief = {
        "action": "agent/brief",
        "target": "station:id/station:desk",
        "quotas": [{"kind": "seallink/count", "max": "5", "resource": "station:id/station:desk", "unit": "starts", "window": "term"}],
    }
    cl0 = {"machine_terms": {"capabilities": [cap_brief]}, "text": "Briefing terms."}
    contract = {
        "type": "seallink-contract/1",
        "network": "main",
        "genesis": GENESIS,
        "profile": base["bundle"]["contract"]["profile"],
        "window": {"not_before_height": 740000, "not_after_height": 760000},
        "contract_salt": "22" * 32,
        "clause_commitments": [sl.clause_commit(cl_salt, cl0)],
        "machine_clause_indices": [0],
        "seal": {"txid": c_seal_txid, "vout": 0, "script_policy": c_seal_pol},
        "parties": [
            {"party_id": "p-alice", "role": "client", "signing_policy": {"m": 1, "pks": [alice_g_pk]}},
            {"party_id": "p-agent", "role": "worker", "signing_policy": {"m": 1, "pks": [agent_pk]}},
        ],
    }
    cid = sl.object_id(contract)
    assent_a = _sign({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid, "party_id": "p-alice", "party_role": "client", "issued_at": old_t, "expires_at": old_t + 3600, "nonce": _h("na-9d")}, alice_g_sk)
    assent_b = _sign({"type": "seallink-assent/1", "network": "main", "genesis": GENESIS, "target_type": "seallink-contract/1", "target_id": cid, "party_id": "p-agent", "party_role": "worker", "issued_at": old_t, "expires_at": old_t + 3600, "nonce": _h("nb-9d")}, agent_sk)

    # window_only grant for agent/brief (require_seal: false, window <= 12 blocks) bound to the expired contract!
    grant_p = {
        "type": "seallink-grant/1",
        "network": "main",
        "genesis": GENESIS,
        "issuer": {"name": "id/alice9d", "registration": alice_reg, "owner_policy": alice_own_pol, "role_policy": {"m": 1, "pks": [alice_g_pk]}},
        "recipient": {"mode": "key", "key": agent_pk},
        "executor": {"name": "id/station", "key": rcpt_pk},
        "capabilities": [cap_brief],
        "not_before_height": 750500,
        "not_after_height": 750510,
        "recent_block": ch9d["tip_hash"],
        "revocation": {"mode": "window_only"},
        "contract_id": cid,
    }
    grant_env = _sign(grant_p, alice_g_sk)
    gid = sl.object_id(grant_p)

    def _run_inv(inject_ancient_txid: bool) -> sv.VerifierResult:
        entry = {"grant_id": gid}
        if inject_ancient_txid:
            entry["issuance_txid"] = old_txid
        inv_p = {
            "type": "seallink-invocation/1",
            "network": "main",
            "genesis": GENESIS,
            "nonce": _h(f"poc9d-req-{inject_ancient_txid}"),
            "action": "agent/brief",
            "target": "station:id/station:desk",
            "arguments": {"task_id": "t-1", "brief_sha256": _h("hello"), "max_duration_sec": "60"},
            "executor": {"name": "id/station", "key": rcpt_pk},
            "iat": NOW,
            "exp": NOW + 60,
            "proof_path": [entry],
        }
        inv_env = _sign(inv_p, agent_sk)
        b_ctx = {"grants": [grant_env], "contract": contract, "contract_assents": [assent_a, assent_b], "disclosed_clauses": {"0": {"clause": cl0, "salt_hex": cl_salt}}}
        ecfg = {"name": "id/station", "key": rcpt_pk, "actions": ["agent/brief"], "station_slot_bindings": {"station:id/station:desk": [{"name": "id/alice9d", "registration": alice_reg, "owner_policy": alice_own_pol}]}}
        j = sv.FencedJournal(_h(f"poc9d-j-{inject_ancient_txid}"), chain_scope=("main", GENESIS))
        return v.admit_and_reserve(inv_env, b_ctx, sv.ChainView(ch9d), j, ecfg)

    r_honest = _run_inv(False)
    r_travel = _run_inv(True)
    print(f"  Expired 10d-old assents WITHOUT issuance_txid         : {r_honest.verdict} / {r_honest.refusal_code}")
    print(f"  Expired 10d-old assents WITH arbitrary ancient txid   : {r_travel.verdict} / {r_travel.refusal_code} (72h TTL BYPASSED!)")
    assert r_honest.verdict == "REFUSE" and r_honest.refusal_code == "CONTRACT_ASSENT_INVALID"
    assert r_travel.verdict == "ADMIT"
    print("  CONFIRMED: Arbitrary historical txid in proof_path[0].issuance_txid time-travels window_only contract assents!\n")


def poc_9e_log_seal_freeze_fail_open_on_missing_spend_tx() -> None:
    print("=== PoC 9E: 0x0b(role='log_seal') Freeze Fails Open on Missing Spend Tx (stx_nxt is None) ===")
    e = _build_log_env("poc9e", "notary", 1, start_h=750100)
    ch = e["ch"]
    cp1, cp1_tx = e["cps"][0], e["cp_txids"][0]
    # Mark cp1:1 as spent by a txid that is ABSENT from chain.txs!
    missing_spender = _h("poc9e-missing-pre-freeze-spender")
    ch["txs"][cp1_tx]["outputs"]["1"]["spent_by_txid"] = missing_spender

    v = sv.Tier1Verifier(require_jsonschema=True)
    r_no_freeze = v.verify_log_checkpoint(cp1, cp1_tx, sv.ChainView(ch))

    # Now add 0x0b(role="log_seal", h_c = 750115 > h_cp1=750110) on issuer's name!
    ch_frozen = copy.deepcopy(ch)
    brk_obj = {
        "type": "seallink-credential-break/1",
        "genesis": GENESIS,
        "issuer": {"name": e["issuer"]["name"], "registration": e["issuer"]["reg"]},
        "name_input": {"txid": e["issuer"]["upd0_txid"], "vout": 0},
        "role": "log_seal",
        "log_id": e["log_id"],
        "h_c": 750115,
    }
    op_0b = sl.encode_opreturn(0x0B, sl.signing_digest(brk_obj).hex(), h_c=750115).hex()
    nh = ch_frozen["names"][e["issuer"]["name"]]
    prev_u = nh["updates"][-1]
    spk_own = sl.compile_script_policy(e["issuer"]["own_pol"])[0]
    u0b = {
        "op": "NAME_UPDATE", "txid": _h("poc9e-0b-tx"), "vout": 0, "confirmed_height": 750120,
        "owner_policy": e["issuer"]["own_pol"],
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", spk_own, name=e["issuer"]["name"].encode(), value=sl.jcs_encode({"link": {"notary": e["issuer"]["role_pk"]}})).hex(),
        "opreturn_hex": op_0b, "opreturns": [{"script_pubkey_hex": op_0b, "value_sat": 0}],
        "prev_input": {"txid": prev_u["txid"], "vout": prev_u["vout"], "witness_policy": e["issuer"]["own_pol"], "sighash_bytes": [0x01]},
    }
    nh["updates"].append(u0b)
    ch_frozen["name_registrations"][e["issuer"]["name"]] = [nh]
    _attach_blocks(ch_frozen)

    r_frozen = v.verify_log_checkpoint(cp1, cp1_tx, sv.ChainView(ch_frozen))
    print(f"  Missing spend tx on cp1:1 WITHOUT 0x0b(log_seal) : {r_no_freeze.verdict} / {r_no_freeze.refusal_code}")
    print(f"  Missing spend tx on cp1:1 WITH 0x0b(log_seal)    : {r_frozen.verdict} / {r_frozen.refusal_code} (FAIL-OPEN ROLLBACK!)")
    assert r_no_freeze.verdict == "REFUSE" and r_no_freeze.refusal_code == "CHAIN_FRAME_INVALID"
    assert r_frozen.verdict == "ADMIT"
    print("  CONFIRMED: 0x0b(role='log_seal') fails open when cp:1 spending tx is absent from chain.txs!\n")


def poc_9f_federation_config_fail_open_and_origin_bundle_confusion() -> None:
    print("=== PoC 9F: verify_federation_disclosure Missing runtime_config_sha256 Fail-Open + Origin Bundle Confusion ===")
    sec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    base = copy.deepcopy(next(c for c in sec["cases"] if c["id"] == "federation-contour-a-p256-l2-admit")["inputs"])
    v = sv.Tier1Verifier(require_jsonschema=True, enabled_modules={"core", "federated-screening"})

    # 9F-i: Passing an unrelated recipient origin_bundle in peer_ctx["origin_bundle"] falsely fails non-origin issuer!
    def _run_fed(inp_d: dict) -> sv.VerifierResult:
        ch = inp_d["chain"]
        j = sv.FencedJournal(inp_d["journal"]["journal_id"], chain_scope=(ch["network"], ch["genesis"]))
        return v.verify_federation_disclosure(inp_d["policy"], inp_d["peer_ctx"], inp_d["grant"], sv.ChainView(ch), journal=j)

    r_clean = _run_fed(base)
    inp_ob = copy.deepcopy(base)
    # Grab an unrelated valid origin_bundle (simulating an origin-certified recipient!)
    rel_ob = next(c for c in sec["cases"] if c["id"] == "d11-0x13-voluntary-rebind-mode-none-exact-maturity-step3-admit")["inputs"]["origin_bundle"]
    inp_ob["peer_ctx"]["origin_bundle"] = copy.deepcopy(rel_ob)
    r_ob_conf = _run_fed(inp_ob)
    print(f"  9F-i  Clean federation disclosure                       : {r_clean.verdict}")
    print(f"  9F-i  Same with recipient peer_ctx['origin_bundle']     : {r_ob_conf.verdict} / {r_ob_conf.refusal_code} (FALSE REFUSAL!)")
    assert r_clean.verdict == "ADMIT"
    assert r_ob_conf.verdict == "REFUSE" and r_ob_conf.refusal_code == "ORIGIN_UNVERIFIED"

    # 9F-ii: Contract declaring config_sha256: mismatched runtime_config_sha256 refuses at Step 8 (CONTRACT_CONFIG_MISMATCH),
    # while OMITTED runtime_config_sha256 silently bypasses Step 8 identically to a matching config_sha256 (fail-open at :15638)!
    base_cfg = copy.deepcopy(next(c for c in sec["cases"] if c["id"] == "d16-bnd-federation-contract-not-after-unix-exact-eq-refuse")["inputs"])
    c_cfg_sha = base_cfg["peer_ctx"]["contract"]["config_sha256"]
    assert isinstance(c_cfg_sha, str) and len(c_cfg_sha) == 64
    assert "runtime_config_sha256" not in base_cfg["policy"]
    # Move chain.now 1s earlier so contract.window.not_after_unix is strictly in the future
    base_cfg["chain"]["now"] = base_cfg["peer_ctx"]["contract"]["window"]["not_after_unix"] - 1
    r_omitted = _run_fed(base_cfg)
    inp_wrong_cfg = copy.deepcopy(base_cfg)
    inp_wrong_cfg["policy"]["runtime_config_sha256"] = "00" * 32
    r_wrong = _run_fed(inp_wrong_cfg)
    inp_match_cfg = copy.deepcopy(base_cfg)
    inp_match_cfg["policy"]["runtime_config_sha256"] = c_cfg_sha
    r_match = _run_fed(inp_match_cfg)
    print(f"  9F-ii Contract(config_sha256) + wrong runtime_config_sha256   : {r_wrong.verdict} / {r_wrong.refusal_code}")
    print(f"  9F-ii Contract(config_sha256) + match runtime_config_sha256   : {r_match.verdict} / {r_match.refusal_code} (passed Step 8 contract check)")
    print(f"  9F-ii Contract(config_sha256) + OMITTED runtime_config_sha256 : {r_omitted.verdict} / {r_omitted.refusal_code} (BYPASSED Step 8 CONTRACT_CONFIG_MISMATCH!)")
    assert r_wrong.verdict == "REFUSE" and r_wrong.refusal_code == "CONTRACT_CONFIG_MISMATCH"
    assert r_match.refusal_code != "CONTRACT_CONFIG_MISMATCH"
    assert r_omitted.refusal_code == r_match.refusal_code != "CONTRACT_CONFIG_MISMATCH"
    print("  CONFIRMED: verify_federation_disclosure fails open on missing runtime_config_sha256 and confuses recipient origin_bundle!")


if __name__ == "__main__":
    poc_9a_stateful_gatekeeper_deadlock_on_seq_jump()
    poc_9b_trusted_epoch_anchor_defects()
    poc_9c_reorg_consecutive_increment_fraud_bypass()
    poc_9d_window_only_contract_assent_time_travel()
    poc_9e_log_seal_freeze_fail_open_on_missing_spend_tx()
    poc_9f_federation_config_fail_open_and_origin_bundle_confusion()
    print("\nALL PoC 09 CHECKS CONFIRMED.")

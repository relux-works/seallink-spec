#!/usr/bin/env python3
"""H-S4-07 Counterexample: Provisional gossip handover asymmetry (release bypass & notary permanent DoS) (Badge I, tier-1).

Demonstrates BOTH live Badge I failures on unmodified tools/seallink_verifier.py:
  1. Release malware-revocation bypass during handover maturation window (L16809):
     - Trusted release issuer has pinned log_id = L_0. Ticket cites matured non-terminal
       release_head_checkpoint = L_0 seq 1 (terminal == False).
     - Operator initiates a handover (maturing L_0 seq 2 terminal -> maturing L_1) and gossips a
       validly link.release-signed seallink-log-revocation/1 for exact `rel:<release_id>|*` tagged
       with maturing successor log_id = L_1.
     - verify_artifact_ticket L16809 (`if g_role != "notary" and p_lids and a_lids and g_lid not in (p_lids | a_lids): continue`)
       SILENTLY DROPS the valid malware revocation and returns ADMIT for the compromised release!
  2. Stale RBF'd/reorged notary gossip permanently un-overridable (L16815):
     - Trusted notary (allow_reinstatement = True) gossips `target:<id>|*` revocation (state_seq = 1)
       tagged with RBF'd/reorged handover successor log_id = L1_old.
     - Canonical active-chain successor epoch L1_new publishes confirmed reinstatement (state_seq = 2 > 1).
     - Because L16809 matches notary gossip across any log_id while L16815 requires `g_lid in head_vlids`,
       the stale L1_old gossip is permanently un-overridable -> refuses ARTIFACT_POLICY_DENIED forever!
"""
from __future__ import annotations

import copy
import os
import sys
from pathlib import Path
from typing import Any


def _find_repo_root() -> Path:
    env_r = os.environ.get("SEALLINK_REPO_ROOT")
    if env_r and (Path(env_r) / "tools" / "seallink_verifier.py").is_file():
        return Path(env_r)
    for parent in Path(__file__).resolve().parents:
        if (parent / "tools" / "seallink_verifier.py").is_file():
            return parent
    if (Path.cwd() / "tools" / "seallink_verifier.py").is_file():
        return Path.cwd()
    return Path("/home/agent/seallink-spec")


REPO_ROOT = _find_repo_root()
sys.path.insert(0, str(REPO_ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(f"h-s4-07:{label}".encode("utf-8")).hex()


def _kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"h-s4-07:{label}")
    return {"sk": sk, "xonly": sl.xonly_pubkey(sk), "comp": sl.compressed_pubkey(sk)}


def _spk_hex(pol: dict[str, Any]) -> str:
    return sl.compile_script_policy(pol)[0].hex()


def _must_schema(schema_ref: str, obj: Any, label: str) -> None:
    err = sv.validate_against_schema(schema_ref, obj, require_jsonschema=True)
    assert err is None, f"Draft 2020-12 schema failure on {label} ({schema_ref}): {err}"


def _make_chain(tip: int, now: int) -> dict[str, Any]:
    blocks: dict[str, int] = {}
    block_times: dict[str, int] = {}
    for h in range(90, tip + 1):
        bh = _h32(f"blk:{h}")
        blocks[bh] = h
        block_times[str(h)] = (now - 15) - (tip - h) * 600
    tip_hash = _h32(f"blk:{tip}")
    return {
        "best_header_height": tip,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": now - 100,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip, "id": "peer-1"}],
        "genesis": GENESIS_MAIN,
        "in_ibd": False,
        "names": {},
        "network": "main",
        "node_reachable": True,
        "now": now,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip},
            "start": {"hash": tip_hash, "height": tip},
        },
        "tip_first_sight": now - 5,
        "tip_hash": tip_hash,
        "tip_header_time": now - 10,
        "tip_height": tip,
        "tip_median_time_past": now - 15,
        "txindex": True,
        "txs": {},
    }


def _add_0x14_tx(
    chain_d: dict[str, Any],
    txid: str,
    height: int,
    prev_txid: str,
    prev_vout: int,
    cp_env: dict[str, Any],
    v1_pol: dict[str, Any],
    *,
    spent_by: str | None = None,
) -> None:
    opret = sl.encode_opreturn(0x14, sl.content_addr(cp_env)).hex()
    v1_out: dict[str, Any] = {"script_pubkey_hex": _spk_hex(v1_pol), "value_sat": 1000}
    if spent_by is not None:
        v1_out["spent_by_txid"] = spent_by
    chain_d["txs"][txid] = {
        "block_hash": _h32(f"blk:{height}"),
        "block_time": chain_d["block_times"][str(height)],
        "confirmed_height": height,
        "inputs": [sv.make_segwit_input(prev_txid, prev_vout, witness_extra=[v1_pol["pk"]])],
        "opreturns": [{"script_pubkey_hex": opret, "value_sat": 0, "vout": 0}],
        "outputs": {"0": {"script_pubkey_hex": opret, "value_sat": 0}, "1": v1_out},
    }


def _build_fixture() -> dict[str, Any]:
    now = 1750000000
    tip = 120
    ch = _make_chain(tip, now)

    k_r_own, k_rel, k_r_seal = _kp("rel-own"), _kp("rel-role"), _kp("rel-seal")
    k_n_own, k_not, k_n_seal = _kp("not-own"), _kp("not-role"), _kp("not-seal")
    r_own_pol, r_seal_pol = {"kind": "key", "pk": k_r_own["comp"]}, {"kind": "key", "pk": k_r_seal["comp"]}
    n_own_pol, n_seal_pol = {"kind": "key", "pk": k_n_own["comp"]}, {"kind": "key", "pk": k_n_seal["comp"]}
    r_reg, n_reg = {"txid": _h32("rel-reg"), "vout": 0}, {"txid": _h32("not-reg"), "vout": 0}

    for nm, rg, op, role_k, pk_x in [
        ("id/rel", r_reg, r_own_pol, "release", k_rel["xonly"]),
        ("id/not", n_reg, n_own_pol, "notary", k_not["xonly"]),
    ]:
        nh = sv.make_name_history(nm, rg, op, {"link": {role_k: pk_x}}, first_height=92, update_height=95)
        for u in nh["updates"]:
            u["block_hash"] = _h32(f"blk:{u['confirmed_height']}")
        ch["names"][nm] = nh

    r_pin = {"name": "id/rel", "owner_policy": r_own_pol, "registration": r_reg, "role_policy": {"m": 1, "pks": [k_rel["xonly"]]}}
    n_pin = {"name": "id/not", "owner_policy": n_own_pol, "registration": n_reg, "role_policy": {"m": 1, "pks": [k_not["xonly"]]}}

    art_id = {"digest": _h32("app-pkg"), "scheme": "sha256"}
    target_id = sl.artifact_target_id(art_id)

    # --- Release log L_r0 (seq 1 non-terminal) ---
    r_gen_tx = _h32("r-gen")
    r_gen_op = {"txid": r_gen_tx, "vout": 1}
    tx_r1 = _h32("r-cp1")
    ch["txs"][r_gen_tx] = {
        "block_hash": _h32("blk:99"), "block_time": ch["block_times"]["99"], "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("r-fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(r_seal_pol), "spent_by_txid": tx_r1, "value_sat": 1000}},
    }
    lid_r0 = sl.compute_log_id("main", GENESIS_MAIN, "release", "id/rel", r_reg, r_gen_op)
    lid_r1_maturing = _h32("maturing-release-handover-L1")

    rel_p = {
        "artifact_identity": art_id, "genesis": GENESIS_MAIN, "issuer": r_pin,
        "lifecycle": "log_tracked", "log_id": lid_r0, "network": "main",
        "product_id": "org.example/app", "release_seq": 1, "released_at": now - 5000,
        "target_sha256": target_id, "type": "seallink-release/1", "version_str": "1.0.0",
    }
    rel_env = sl.sign_envelope(rel_p, [k_rel["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/ReleaseRecord", rel_env, "rel_env")
    rel_id = sl.object_id(rel_p)
    d_rel = sl.log_entry_digest(0x01, sl.content_addr(rel_env))
    rb1_root, rb1_pfs = sl.build_log_batch_root([d_rel])

    cp_r1_p = {
        "batch_count": 1, "batch_root": rb1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": r_gen_op, "issuer": r_pin, "log_id": lid_r0, "network": "main",
        "next_log_policy": r_seal_pol, "next_log_vout": 1, "prev_log_outpoint": r_gen_op,
        "role": "release", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_r1 = sl.sign_envelope(cp_r1_p, [k_rel["sk"]])
    _add_0x14_tx(ch, tx_r1, 100, r_gen_tx, 1, cp_r1, r_seal_pol, spent_by=None)

    # --- Notary log L_n0 (seq 1 issues act, seq 2 terminal handover -> L_n1_new) -> L_n1_new (seq 1 + seq 2 reinstates target) ---
    n_gen_tx = _h32("n-gen")
    n_gen_op = {"txid": n_gen_tx, "vout": 1}
    tx_n0_1, tx_n0_2, tx_n1_1, tx_n1_2 = _h32("n0-cp1"), _h32("n0-cp2-term"), _h32("n1-cp1"), _h32("n1-cp2-reinst")
    ch["txs"][n_gen_tx] = {
        "block_hash": _h32("blk:99"), "block_time": ch["block_times"]["99"], "confirmed_height": 99,
        "inputs": [sv.make_segwit_input(_h32("n-fund"), 0)],
        "outputs": {"1": {"script_pubkey_hex": _spk_hex(n_seal_pol), "spent_by_txid": tx_n0_1, "value_sat": 1000}},
    }
    lid_n0 = sl.compute_log_id("main", GENESIS_MAIN, "notary", "id/not", n_reg, n_gen_op)

    na_p = {
        "act_kind": "artifact-notarization", "attested_at": now - 5000,
        "details": {"artifact_identity": art_id, "claims": [{"claim_id": "org.example/clean", "verdict": "pass"}], "kind": "artifact-notarization"},
        "genesis": GENESIS_MAIN, "lifecycle": "log_tracked", "log_id": lid_n0, "network": "main",
        "notary": n_pin, "target_sha256": target_id, "tip_hash": _h32("blk:100"), "tip_height": 100,
        "type": "seallink-notary/1",
    }
    na_env = sl.sign_envelope(na_p, [k_not["sk"]])
    _must_schema("schemas/credential.schema.json#/$defs/NotaryAct", na_env, "na_env")
    act_id = sl.object_id(na_p)
    d_na = sl.log_entry_digest(0x01, sl.content_addr(na_env))
    nb1_root, nb1_pfs = sl.build_log_batch_root([d_na])

    cp_n0_1_p = {
        "batch_count": 1, "batch_root": nb1_root, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": n_gen_op, "issuer": n_pin, "log_id": lid_n0, "network": "main",
        "next_log_policy": n_seal_pol, "next_log_vout": 1, "prev_log_outpoint": n_gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_n0_1 = sl.sign_envelope(cp_n0_1_p, [k_not["sk"]])
    sid_n0_1 = sl.checkpoint_state_id(cp_n0_1_p)
    n0_leaves = [sl.ckpt_leaf(1, sid_n0_1)]

    cp_n0_2_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.rfc9162_mth(n0_leaves).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": n_gen_op, "handover_next_policy": n_seal_pol, "handover_next_vout": 1,
        "issuer": n_pin, "log_id": lid_n0, "network": "main", "prev_checkpoint_id": sid_n0_1,
        "prev_log_outpoint": {"txid": tx_n0_1, "vout": 1}, "role": "notary", "seq": 2,
        "terminal": True, "type": "seallink-log-checkpoint/1",
    }
    cp_n0_2 = sl.sign_envelope(cp_n0_2_p, [k_not["sk"]])

    n1_gen_op = {"txid": tx_n0_2, "vout": 1}
    lid_n1_new = sl.compute_log_id(
        "main", GENESIS_MAIN, "notary", "id/not", n_reg, n1_gen_op,
        predecessor_log_id=lid_n0, predecessor_terminal_denials_root=sl.SMT_EMPTY_ROOT,
    )
    lid_n1_old_rbf = _h32("notary-handover-L1-old-rbf")

    cp_n1_1_p = {
        "batch_count": 0, "batch_root": sl.EMPTY_BATCH_ROOT, "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": n1_gen_op, "issuer": n_pin, "log_id": lid_n1_new, "network": "main",
        "next_log_policy": n_seal_pol, "next_log_vout": 1, "predecessor_log_id": lid_n0,
        "predecessor_terminal_denials_root": sl.SMT_EMPTY_ROOT, "prev_log_outpoint": n1_gen_op,
        "role": "notary", "seq": 1, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_n1_1 = sl.sign_envelope(cp_n1_1_p, [k_not["sk"]])
    sid_n1_1 = sl.checkpoint_state_id(cp_n1_1_p)

    # Reinstatement state_seq=2 in L_n1_new seq 2 superseding false-alarm state_seq=1 gossip
    reinst_t_p = {
        "denial_key": f"target:{target_id}|*", "genesis": GENESIS_MAIN, "issued_at": now - 2000,
        "issuer": n_pin, "log_id": lid_n1_new, "network": "main", "prev_record_id": _h32("rev1-ca"),
        "reason_code": "false_alarm", "role": "notary", "state_seq": 2, "type": "seallink-log-reinstatement/1",
    }
    reinst_t = sl.sign_envelope(reinst_t_p, [k_not["sk"]])
    _must_schema("schemas/log.schema.json#/$defs/LogReinstatement", reinst_t, "reinst_t")
    d_rt = sl.log_entry_digest(0x03, sl.content_addr(reinst_t))
    nb2_root, _ = sl.build_log_batch_root([d_rt])
    kv_n1_2 = {f"target:{target_id}|*": sl.content_addr(reinst_t)}
    cp_n1_2_p = {
        "batch_count": 1, "batch_root": nb2_root, "checkpoints_root": sl.rfc9162_mth([sl.ckpt_leaf(1, sid_n1_1)]).hex(),
        "cumulative_entries_count": 1, "denials_root": sl.smt_root(kv_n1_2), "genesis": GENESIS_MAIN,
        "genesis_seal_outpoint": n1_gen_op, "issuer": n_pin, "log_id": lid_n1_new, "network": "main",
        "next_log_policy": n_seal_pol, "next_log_vout": 1, "predecessor_log_id": lid_n0,
        "prev_checkpoint_id": sid_n1_1, "prev_log_outpoint": {"txid": tx_n1_1, "vout": 1},
        "role": "notary", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp_n1_2 = sl.sign_envelope(cp_n1_2_p, [k_not["sk"]])

    _add_0x14_tx(ch, tx_n0_1, 100, n_gen_tx, 1, cp_n0_1, n_seal_pol, spent_by=tx_n0_2)
    _add_0x14_tx(ch, tx_n0_2, 102, tx_n0_1, 1, cp_n0_2, n_seal_pol, spent_by=tx_n1_1)
    _add_0x14_tx(ch, tx_n1_1, 104, tx_n0_2, 1, cp_n1_1, n_seal_pol, spent_by=tx_n1_2)
    _add_0x14_tx(ch, tx_n1_2, 106, tx_n1_1, 1, cp_n1_2, n_seal_pol, spent_by=None)

    policy = {
        "allow_reinstatement": True,
        "mode": "standard",
        "quorum_m": 1,
        "require_release": True,
        "required_claims": ["org.example/clean"],
        "trusted_notaries": [{"log_id": lid_n0, "notary_pin": {"name": "id/not", "registration": n_reg}}],
        "trusted_release_issuers": [{
            "allowed_product_prefixes": ["org.example/"],
            "issuer_pin": {"name": "id/rel", "registration": r_reg},
            "log_id": lid_r0,
        }],
    }
    _must_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", policy, "policy")

    ticket = {
        "artifact_identity": art_id,
        "genesis": GENESIS_MAIN,
        "network": "main",
        "notarizations": [{
            "act_smt_proof": sl.smt_prove(kv_n1_2, f"act:{act_id}|*"),
            "batch_proof": nb1_pfs[d_na],
            "checkpoint": cp_n0_1,
            "checkpoint_txid": tx_n0_1,
            "checkpoints_proof": sl.rfc9162_inclusion_proof(n0_leaves, 0),
            "head_checkpoint": cp_n1_2,
            "head_checkpoint_txid": tx_n1_2,
            "notary_act": na_env,
            "predecessor_chain": [{"checkpoint": cp_n0_2, "checkpoint_txid": tx_n0_2}],
            "target_smt_proof": sl.smt_prove(kv_n1_2, f"target:{target_id}|*"),
            "target_state_record": reinst_t,
        }],
        "release": rel_env,
        "release_batch_proof": rb1_pfs[d_rel],
        "release_checkpoint": cp_r1,
        "release_checkpoint_txid": tx_r1,
        "release_smt_proof": sl.smt_prove({}, f"rel:{rel_id}|*"),
        "target_sha256": target_id,
        "type": "seallink-ticket/1",
    }
    _must_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", ticket, "ticket")

    # Gossip revocations:
    gossip_rel_same_lid = sl.sign_envelope({
        "denial_key": f"rel:{rel_id}|*", "genesis": GENESIS_MAIN, "issued_at": now - 1000,
        "issuer": r_pin, "log_id": lid_r0, "network": "main", "reason_code": "malware",
        "role": "release", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [k_rel["sk"]])
    gossip_rel_maturing_l1 = sl.sign_envelope({
        "denial_key": f"rel:{rel_id}|*", "genesis": GENESIS_MAIN, "issued_at": now - 1000,
        "issuer": r_pin, "log_id": lid_r1_maturing, "network": "main", "reason_code": "malware",
        "role": "release", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [k_rel["sk"]])
    gossip_not_l1_new = sl.sign_envelope({
        "denial_key": f"target:{target_id}|*", "genesis": GENESIS_MAIN, "issued_at": now - 3000,
        "issuer": n_pin, "log_id": lid_n1_new, "network": "main", "reason_code": "alert",
        "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [k_not["sk"]])
    gossip_not_l1_old_rbf = sl.sign_envelope({
        "denial_key": f"target:{target_id}|*", "genesis": GENESIS_MAIN, "issued_at": now - 3000,
        "issuer": n_pin, "log_id": lid_n1_old_rbf, "network": "main", "reason_code": "alert",
        "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1",
    }, [k_not["sk"]])
    for lbl, g in [
        ("gossip_rel_same_lid", gossip_rel_same_lid),
        ("gossip_rel_maturing_l1", gossip_rel_maturing_l1),
        ("gossip_not_l1_new", gossip_not_l1_new),
        ("gossip_not_l1_old_rbf", gossip_not_l1_old_rbf),
    ]:
        _must_schema("schemas/log.schema.json#/$defs/LogRevocation", g, lbl)

    return {
        "ch": ch,
        "gossip_not_l1_new": gossip_not_l1_new,
        "gossip_not_l1_old_rbf": gossip_not_l1_old_rbf,
        "gossip_rel_maturing_l1": gossip_rel_maturing_l1,
        "gossip_rel_same_lid": gossip_rel_same_lid,
        "policy": policy,
        "ticket": ticket,
    }


def test_regression_control() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})

    # 1. Clean ticket with no gossip ADMITs
    r_clean = ver.verify_artifact_ticket(fx["ticket"], fx["policy"], sv.ChainView(fx["ch"]))
    assert r_clean.verdict == "ADMIT", f"Clean ticket control failed: {r_clean}"

    # 2. Release gossip with same log_id=L_r0 DOES veto (ARTIFACT_POLICY_DENIED)
    r_rel_same = ver.verify_artifact_ticket(
        fx["ticket"], fx["policy"], sv.ChainView(fx["ch"]), provisional_revocations=[fx["gossip_rel_same_lid"]]
    )
    assert r_rel_same.verdict == "REFUSE" and r_rel_same.refusal_code == "ARTIFACT_POLICY_DENIED", (
        f"Same-log release gossip veto control failed: {r_rel_same}"
    )

    # 3. Notary gossip with canonical log_id=L_n1_new (state_seq=1) IS cleanly superseded by confirmed state_seq=2 reinstatement -> ADMIT!
    r_not_sup = ver.verify_artifact_ticket(
        fx["ticket"], fx["policy"], sv.ChainView(fx["ch"]), provisional_revocations=[fx["gossip_not_l1_new"]]
    )
    assert r_not_sup.verdict == "ADMIT", f"Canonical notary reinstatement supersession control failed: {r_not_sup}"


def test_demonstration_gap() -> None:
    fx = _build_fixture()
    ver = sv.Tier1Verifier("main", GENESIS_MAIN, enforce_schemas=True, require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})

    # Gap A: Valid link.release-signed malware revocation for exact rel:<release_id>|* tagged with
    # maturing handover log_id L_r1 is SILENTLY DROPPED at L16809 -> ADMITs compromised release!
    r_rel_bypass = ver.verify_artifact_ticket(
        fx["ticket"], fx["policy"], sv.ChainView(fx["ch"]), provisional_revocations=[fx["gossip_rel_maturing_l1"]]
    )

    # Gap B: Stale notary gossip tagged with RBF'd/reorged handover L1_old (state_seq=1) CANNOT be
    # overridden by confirmed state_seq=2 reinstatement in active-chain L1_new (L16815) -> permanent DoS!
    r_not_dos = ver.verify_artifact_ticket(
        fx["ticket"], fx["policy"], sv.ChainView(fx["ch"]), provisional_revocations=[fx["gossip_not_l1_old_rbf"]]
    )

    assert r_rel_bypass.verdict == "REFUSE" and r_not_dos.verdict == "ADMIT", (
        f"H-S4-07 GAP: (A) Valid link.release malware revocation for exact rel:<id>|* during maturing "
        f"handover was SILENTLY DROPPED (got {r_rel_bypass.verdict}/{r_rel_bypass.refusal_code}); AND "
        f"(B) Stale notary gossip on RBF'd L1_old permanently refused despite confirmed state_seq=2 "
        f"reinstatement in active L1_new (got {r_not_dos.verdict}/{r_not_dos.refusal_code})!"
    )


if __name__ == "__main__":
    expect_gap = "--expect-gap" in sys.argv[1:]
    try:
        test_regression_control()
    except Exception as exc:
        print(f"REGRESSION CONTROL FAILED: {exc}", file=sys.stderr)
        sys.exit(2)
    try:
        test_demonstration_gap()
    except AssertionError as exc:
        print(f"DEMONSTRATION GAP REPRODUCED: {exc}")
        sys.exit(0 if expect_gap else 1)
    except Exception as exc:
        print(f"UNEXPECTED ERROR IN DEMONSTRATION GAP: {type(exc).__name__}: {exc}", file=sys.stderr)
        sys.exit(4)
    print("UNEXPECTED PASS: test_demonstration_gap did not fail!", file=sys.stderr)
    sys.exit(3)

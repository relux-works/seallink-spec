#!/usr/bin/env python3
"""
PoC S4-04: Gatekeeper (`verify_artifact_ticket`) Veto, Hard-Error & Closure Masking
(`tools/seallink_verifier.py:11806-11807, 11891-11896, 11920-11923, 11946-11949, 12044-12047`):

  Part A — Early `TICKET_PROOF_INVALID` returns in the `release` block (lines 11807, 11896)
           execute BEFORE scanning `notarizations[]` or `valid_gossip_vetoes`, allowing a
           shallow/mismatched `release` to mask:
           (A1) A verified trusted notary `"fail"` global deny-wins veto (`ARTIFACT_POLICY_DENIED`);
           (A2) A verified `target:<target_id>|*` provisional gossip revocation (`ARTIFACT_POLICY_DENIED`);
           (A3) An equivocating `LOG_COMPROMISED` checkpoint in `notarizations[]`, AND suppressing
                its durable `FencedJournal` closure record!

  Part B — Inside `notarizations[]`, `CHAIN_MISMATCH` (lines 11920-11923, despite being in
           `_PROPAGATE_HARD_ERRS`) and `D20-FIX-15(d)` lifecycle-downgrade `ARTIFACT_POLICY_DENIED`
           (lines 11946-11949, 12044-12047) only assign `if first_non_veto_err is None:`, so an
           earlier malformed notarization (`TICKET_PROOF_INVALID`) silently masks both!

Runs against unmodified v1.0.0-draft.20 (e28f381) with strict Draft 2020-12 JSON
schema validation enabled (`enforce_schemas=True, require_jsonschema=True`).
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

WORKTREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WORKTREE / "tools"))

import seallink_ref as sl
import seallink_verifier as sv

MAIN_GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def h32(label: str) -> str:
    return sl.sha256(f"s4-04:{label}".encode("utf-8")).hex()


def make_kp(label: str) -> dict[str, Any]:
    sk = sl.deterministic_privkey(f"s4-04:{label}")
    pk33 = sl.compressed_pubkey(sk)
    xonly = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"sk": sk, "pk33": pk33, "xonly": xonly, "pol": pol, "spk": spk}


def make_cv_tx(
    txid: str,
    block_hash: str,
    height: int,
    vins: list[tuple[str, int, str, str]],
    vouts: list[tuple[int, int, str]],
    *,
    op_return_hex: str | None = None,
) -> dict[str, Any]:
    return {
        "txid": txid,
        "block_hash": block_hash,
        "confirmed_height": height,
        "in_mempool": False,
        "inputs": [
            {
                "prev_txid": ptx,
                "prev_vout": pv,
                "script_sig_hex": "",
                "witness": ["300602010102010101", pk33],
                "prevout_script_pubkey_hex": prev_spk,
            }
            for ptx, pv, prev_spk, pk33 in vins
        ],
        "outputs": {
            str(n): {"value_sat": vs, "script_pubkey_hex": spk}
            for n, vs, spk in vouts
        },
        "opreturns": ([{"vout": 0, "value_sat": 0, "script_pubkey_hex": op_return_hex}] if op_return_hex else []),
        "opreturn_hex": op_return_hex,
    }


def make_name_record(
    name: str,
    owner_kp: dict[str, Any],
    role_key_map: dict[str, str],
    reg_txid: str,
    upd_txid: str,
    bhashes: dict[int, str],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    name_b = name.encode("utf-8")
    rand_b = sl.sha256(f"rand:{name}".encode())[:20]
    reg_op = {"txid": reg_txid, "vout": 0}
    val_b = sl.jcs_encode({"link": role_key_map})
    fu_spk = sl.encode_name_output("NAME_FIRSTUPDATE", bytes.fromhex(owner_kp["spk"]), name=name_b, rand=rand_b, value=b"").hex()
    upd_spk = sl.encode_name_output("NAME_UPDATE", bytes.fromhex(owner_kp["spk"]), name=name_b, value=val_b).hex()
    nn_spk = sl.encode_name_output("NAME_NEW", bytes.fromhex(owner_kp["spk"]), hash20=sl.hash160(rand_b + name_b)).hex()
    rec = {
        "name": name,
        "registration": reg_op,
        "updates": [
            {
                "op": "NAME_FIRSTUPDATE",
                "txid": reg_txid,
                "vout": 0,
                "block_hash": bhashes[10],
                "confirmed_height": 10,
                "output_script_hex": fu_spk,
                "owner_policy": owner_kp["pol"],
                "prev_input": {"txid": h32(f"nn:{name}"), "vout": 0, "sighash_bytes": [1], "witness_policy": owner_kp["pol"]},
            },
            {
                "op": "NAME_UPDATE",
                "txid": upd_txid,
                "vout": 0,
                "block_hash": bhashes[20],
                "confirmed_height": 20,
                "output_script_hex": upd_spk,
                "owner_policy": owner_kp["pol"],
                "prev_input": {"txid": reg_txid, "vout": 0, "sighash_bytes": [1], "witness_policy": owner_kp["pol"]},
            },
        ],
    }
    return rec, reg_op, {"name": name, "registration": reg_op}


def main() -> None:
    tip_h = 200
    base_time = 1700000000
    now_ts = base_time + tip_h * 600 + 30
    bhashes = {h: (MAIN_GENESIS if h == 0 else h32(f"blk-{h}")) for h in range(tip_h + 1)}
    blocks = {bh: h for h, bh in bhashes.items()}

    # Actors: Release Issuer (rel), Notary 1 (n1 - eternal fail/bad), Notary 2 (n2 - log_tracked)
    rel_o, rel_r, rel_s = make_kp("rel-o"), make_kp("rel-r"), make_kp("rel-s")
    n1_o, n1_r = make_kp("n1-o"), make_kp("n1-r")
    n2_o, n2_r, n2_s = make_kp("n2-o"), make_kp("n2-r"), make_kp("n2-s")

    rel_rec, rel_reg, rel_bare = make_name_record("id/rel", rel_o, {"release": rel_r["xonly"]}, h32("rel-reg"), h32("rel-upd"), bhashes)
    n1_rec, n1_reg, n1_bare = make_name_record("id/notary1", n1_o, {"notary": n1_r["xonly"]}, h32("n1-reg"), h32("n1-upd"), bhashes)
    n2_rec, n2_reg, n2_bare = make_name_record("id/notary2", n2_o, {"notary": n2_r["xonly"]}, h32("n2-reg"), h32("n2-upd"), bhashes)

    rel_pin = {"name": "id/rel", "owner_policy": rel_o["pol"], "registration": rel_reg, "role_policy": {"m": 1, "pks": [rel_r["xonly"]]}}
    n1_pin = {"name": "id/notary1", "owner_policy": n1_o["pol"], "registration": n1_reg, "role_policy": {"m": 1, "pks": [n1_r["xonly"]]}}
    n2_pin = {"name": "id/notary2", "owner_policy": n2_o["pol"], "registration": n2_reg, "role_policy": {"m": 1, "pks": [n2_r["xonly"]]}}

    art_id = {"digest": h32("target-artifact"), "scheme": "sha256"}
    target_id = sl.artifact_target_id(art_id)
    other_art_id = {"digest": h32("other-artifact"), "scheme": "sha256"}
    other_target_id = sl.artifact_target_id(other_art_id)

    # 1. Valid eternal release (confirmed deep at h=100) + shallow release anchor (h=200, depth=1 < 6!)
    rel_ok_p = {
        "artifact_identity": art_id,
        "genesis": MAIN_GENESIS,
        "issuer": rel_pin,
        "lifecycle": "eternal",
        "network": "main",
        "product_id": "acme/app",
        "release_seq": 1,
        "released_at": base_time + 100 * 600,
        "target_sha256": target_id,
        "type": "seallink-release/1",
        "version_str": "1.0.0",
    }
    rel_ok_env = sl.sign_envelope(rel_ok_p, [rel_r["sk"]])
    rel_ok_txid = h32("rel-ok-tx")
    rel_shallow_txid = h32("rel-shallow-tx")
    rel_opret = sl.encode_opreturn(0x09, sl.content_addr(rel_ok_env)).hex()

    # Mismatched-target release (schema-valid ReleaseRecord, wrong target_sha256 -> line 11807)
    rel_wrong_p = {**rel_ok_p, "artifact_identity": other_art_id, "target_sha256": other_target_id}
    rel_wrong_env = sl.sign_envelope(rel_wrong_p, [rel_r["sk"]])

    # 2. Notary 1 eternal "fail" act (valid, deep at h=100) -> global deny-wins ARTIFACT_POLICY_DENIED
    n1_fail_p = {
        "act_kind": "artifact-notarization",
        "attested_at": base_time + 100 * 600,
        "details": {
            "artifact_identity": art_id,
            "claims": [{"claim_id": "audit/static-scan", "verdict": "fail"}],
            "kind": "artifact-notarization",
        },
        "genesis": MAIN_GENESIS,
        "lifecycle": "eternal",
        "network": "main",
        "notary": n1_pin,
        "target_sha256": target_id,
        "tip_hash": bhashes[100],
        "tip_height": 100,
        "type": "seallink-notary/1",
    }
    n1_fail_env = sl.sign_envelope(n1_fail_p, [n1_r["sk"]])
    n1_fail_txid = h32("n1-fail-tx")
    n1_fail_opret = sl.encode_opreturn(0x04, sl.content_addr(n1_fail_env)).hex()

    # Notary 1 malformed act (wrong target_sha256 -> sets first_non_veto_err="TICKET_PROOF_INVALID")
    n1_bad_p = {**n1_fail_p, "target_sha256": other_target_id, "details": {"artifact_identity": other_art_id, "claims": [{"claim_id": "audit/static-scan", "verdict": "pass"}], "kind": "artifact-notarization"}}
    n1_bad_env = sl.sign_envelope(n1_bad_p, [n1_r["sk"]])

    # 3. Notary 2 log_tracked log L2 + equivocating checkpoint at seq=1 (cp2_a vs cp2_b -> LOG_COMPROMISED)
    n2_g_txid = h32("n2-g-tx")
    n2_g_op = {"txid": n2_g_txid, "vout": 0}
    l2_id = sl.compute_log_id("main", MAIN_GENESIS, "notary", "id/notary2", n2_reg, n2_g_op)

    n2_act_p = {
        "act_kind": "artifact-notarization",
        "attested_at": base_time + 100 * 600,
        "details": {
            "artifact_identity": art_id,
            "claims": [{"claim_id": "audit/static-scan", "verdict": "pass"}],
            "kind": "artifact-notarization",
        },
        "genesis": MAIN_GENESIS,
        "lifecycle": "log_tracked",
        "log_id": l2_id,
        "network": "main",
        "notary": n2_pin,
        "target_sha256": target_id,
        "tip_hash": bhashes[100],
        "tip_height": 100,
        "type": "seallink-notary/1",
    }
    n2_act_env = sl.sign_envelope(n2_act_p, [n2_r["sk"]])
    n2_act_leaf = sl.log_entry_digest(0x01, sl.content_addr(n2_act_env))
    n2_b_root, n2_b_proofs = sl.build_merkle_tree([n2_act_leaf])

    # Checkpoint A (seeded in journal as observed head at seq=1)
    cp2_a_p = {
        "batch_count": 0,
        "batch_root": sl.EMPTY_BATCH_ROOT,
        "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 0,
        "denials_root": sl.SMT_EMPTY_ROOT,
        "genesis": MAIN_GENESIS,
        "genesis_seal_outpoint": n2_g_op,
        "issuer": n2_pin,
        "log_id": l2_id,
        "network": "main",
        "next_log_policy": n2_s["pol"],
        "next_log_vout": 1,
        "prev_log_outpoint": n2_g_op,
        "role": "notary",
        "seq": 1,
        "terminal": False,
        "type": "seallink-log-checkpoint/1",
    }
    cp2_a_env = sl.sign_envelope(cp2_a_p, [n2_r["sk"]])
    cp2_a_txid = h32("cp2-a-tx")

    # Checkpoint B (equivocating seq=1 with DIFFERENT batch_root -> different checkpoint_state_id!)
    cp2_b_p = {**cp2_a_p, "batch_count": 1, "batch_root": n2_b_root, "cumulative_entries_count": 1}
    cp2_b_env = sl.sign_envelope(cp2_b_p, [n2_r["sk"]])
    cp2_b_txid = h32("cp2-b-tx")

    # Notary 2 acts for Part B:
    # (B1) CHAIN_MISMATCH act (wrong genesis, schema-valid)
    n2_mismatch_p = {**n2_act_p, "genesis": h32("wrong-genesis")}
    n2_mismatch_env = sl.sign_envelope(n2_mismatch_p, [n2_r["sk"]])
    # (B2) Lifecycle downgrade act (eternal instead of pinned log_tracked)
    n2_downgrade_p = {k: v for k, v in n2_act_p.items() if k != "log_id"}
    n2_downgrade_p["lifecycle"] = "eternal"
    n2_downgrade_env = sl.sign_envelope(n2_downgrade_p, [n2_r["sk"]])

    # Provisional gossip revocation for target:<target_id>|* from trusted notary 2
    gossip_rev_p = {
        "denial_key": f"target:{target_id}|*",
        "genesis": MAIN_GENESIS,
        "issued_at": base_time + 150 * 600,
        "issuer": n2_pin,
        "log_id": l2_id,
        "network": "main",
        "reason_code": "malware_detected",
        "role": "notary",
        "state_seq": 1,
        "type": "seallink-log-revocation/1",
    }
    gossip_rev_env = sl.sign_envelope(gossip_rev_p, [n2_r["sk"]])

    # Build ChainView for CP2_A (to seed journal) and ChainView for CP2_B (post-reorg equivocation)
    fund_txid = h32("fund")
    base_txs = {
        rel_ok_txid: make_cv_tx(rel_ok_txid, bhashes[100], 100, [(fund_txid, 0, rel_s["spk"], rel_s["pk33"])], [(0, 0, rel_opret)], op_return_hex=rel_opret),
        rel_shallow_txid: make_cv_tx(rel_shallow_txid, bhashes[200], 200, [(fund_txid, 1, rel_s["spk"], rel_s["pk33"])], [(0, 0, rel_opret)], op_return_hex=rel_opret),
        n1_fail_txid: make_cv_tx(n1_fail_txid, bhashes[100], 100, [(fund_txid, 2, n1_o["spk"], n1_o["pk33"])], [(0, 0, n1_fail_opret)], op_return_hex=n1_fail_opret),
        n2_g_txid: make_cv_tx(n2_g_txid, bhashes[50], 50, [(fund_txid, 3, n2_s["spk"], n2_s["pk33"])], [(0, 1000, n2_s["spk"])]),
    }

    def build_cv(cp2_txid: str, cp2_env: dict[str, Any]) -> sv.ChainView:
        cp_opret = sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex()
        txs = {
            **base_txs,
            cp2_txid: make_cv_tx(cp2_txid, bhashes[120], 120, [(n2_g_txid, 0, n2_s["spk"], n2_s["pk33"])], [(0, 0, cp_opret), (1, 1000, n2_s["spk"])], op_return_hex=cp_opret),
        }
        return sv.ChainView({
            "network": "main",
            "genesis": MAIN_GENESIS,
            "tip_height": tip_h,
            "tip_hash": bhashes[tip_h],
            "best_header_height": tip_h,
            "in_ibd": False,
            "txindex": True,
            "node_reachable": True,
            "clock_mode": "operational",
            "now": now_ts,
            "clock_watermark": now_ts - 10,
            "tip_header_time": base_time + tip_h * 600,
            "tip_first_sight": now_ts - 5,
            "credible_utc_interval": [now_ts - 30, now_ts + 30],
            "observation_bracket": {
                "consistent": True,
                "start": {"height": tip_h, "hash": bhashes[tip_h]},
                "end": {"height": tip_h, "hash": bhashes[tip_h]},
            },
            "comparison_peers": [
                {"peer_id": "peer-1", "healthy": True, "height": tip_h, "hash_at_tip": bhashes[tip_h]},
            ],
            "blocks": blocks,
            "txs": txs,
            "spenders": {f"{n2_g_txid}:0": cp2_txid},
            "names": {"id/rel": rel_rec, "id/notary1": n1_rec, "id/notary2": n2_rec},
        })

    cv_a = build_cv(cp2_a_txid, cp2_a_env)
    cv_b = build_cv(cp2_b_txid, cp2_b_env)

    v = sv.Tier1Verifier(
        pinned_network="main",
        pinned_genesis=MAIN_GENESIS,
        operator_min_depth=6,
        enforce_schemas=True,
        require_jsonschema=True,
        enabled_modules=sv.ALL_OPTIONAL_MODULES,
    )

    pol = {
        "allow_reinstatement": False,
        "mode": "standard",
        "quorum_m": 0,
        "require_release": True,
        "required_claims": [],
        "trusted_notaries": [
            {"notary_pin": n1_bare},
            {"log_id": l2_id, "notary_pin": n2_bare},
        ],
        "trusted_release_issuers": [
            {"allowed_product_prefixes": ["acme/"], "issuer_pin": rel_bare},
        ],
    }
    assert sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/GatekeeperPolicy", pol, require_jsonschema=True) is None

    def make_ticket(release_env: dict[str, Any], release_anchor: str, notarizations: list[dict[str, Any]]) -> dict[str, Any]:
        t = {
            "artifact_identity": art_id,
            "genesis": MAIN_GENESIS,
            "network": "main",
            "notarizations": notarizations,
            "release": release_env,
            "release_anchor_txid": release_anchor,
            "target_sha256": target_id,
            "type": "seallink-ticket/1",
        }
        err = sv.validate_against_schema("schemas/profile-artifact.schema.json#/$defs/ArtifactTicket", t, require_jsonschema=True)
        assert err is None, f"ticket schema error: {err}"
        return t

    # ==================================================================
    # PART A1: Valid notary "fail" veto masked by shallow/mismatched release
    # ==================================================================
    print("=== PART A1: Global Deny-Wins Notary 'fail' Veto Masked by Release Error ===")
    ne_fail = {"anchor_txid": n1_fail_txid, "notary_act": n1_fail_env}
    t_a1_ctrl = make_ticket(rel_ok_env, rel_ok_txid, [ne_fail])
    t_a1_shallow = make_ticket(rel_ok_env, rel_shallow_txid, [ne_fail])
    t_a1_mismatch = make_ticket(rel_wrong_env, rel_ok_txid, [ne_fail])

    r_a1_ctrl = v.verify_artifact_ticket(t_a1_ctrl, pol, cv_b)
    r_a1_shallow = v.verify_artifact_ticket(t_a1_shallow, pol, cv_b)
    r_a1_mismatch = v.verify_artifact_ticket(t_a1_mismatch, pol, cv_b)
    assert (r_a1_ctrl.verdict, r_a1_ctrl.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), r_a1_ctrl
    assert (r_a1_shallow.verdict, r_a1_shallow.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_a1_shallow
    assert (r_a1_mismatch.verdict, r_a1_mismatch.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_a1_mismatch
    print(f"  NEG_CTRL (valid release + notary fail):          ({r_a1_ctrl.verdict}, {r_a1_ctrl.refusal_code})")
    print(f"  EXPLOIT_A1a (shallow release + notary fail):     ({r_a1_shallow.verdict}, {r_a1_shallow.refusal_code})  [masked ARTIFACT_POLICY_DENIED!]")
    print(f"  EXPLOIT_A1b (wrong-target release + notary fail):({r_a1_mismatch.verdict}, {r_a1_mismatch.refusal_code})  [masked ARTIFACT_POLICY_DENIED!]")

    # ==================================================================
    # PART A2: Provisional gossip revocation masked by shallow/mismatched release
    # ==================================================================
    print("\n=== PART A2: Provisional Gossip Revocation Masked by Release Error ===")
    t_a2_ctrl = make_ticket(rel_ok_env, rel_ok_txid, [])
    t_a2_shallow = make_ticket(rel_ok_env, rel_shallow_txid, [])
    r_a2_ctrl = v.verify_artifact_ticket(t_a2_ctrl, pol, cv_b, provisional_revocations=[gossip_rev_env])
    r_a2_shallow = v.verify_artifact_ticket(t_a2_shallow, pol, cv_b, provisional_revocations=[gossip_rev_env])
    assert (r_a2_ctrl.verdict, r_a2_ctrl.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), r_a2_ctrl
    assert (r_a2_shallow.verdict, r_a2_shallow.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_a2_shallow
    print(f"  NEG_CTRL (valid release + gossip revocation):    ({r_a2_ctrl.verdict}, {r_a2_ctrl.refusal_code})")
    print(f"  EXPLOIT_A2 (shallow release + gossip revocation):({r_a2_shallow.verdict}, {r_a2_shallow.refusal_code})  [masked ARTIFACT_POLICY_DENIED!]")

    # ==================================================================
    # PART A3: Equivocating LOG_COMPROMISED & durable FencedJournal closure suppressed by release error
    # ==================================================================
    print("\n=== PART A3: LOG_COMPROMISED Equivocation & Journal Closure Suppressed by Release Error ===")
    j_seed = sv.FencedJournal(h32("j-equiv"), chain_scope=("main", MAIN_GENESIS))
    r_seed = v.verify_log_checkpoint(cp2_a_env, cp2_a_txid, cv_a, journal=j_seed)
    assert r_seed.verdict == "ADMIT" and l2_id in j_seed.log_heads, r_seed

    ne_equiv = {
        "act_smt_proof": sl.smt_prove({}, f"act:{sl.object_id(n2_act_p)}|*"),
        "batch_proof": n2_b_proofs[n2_act_leaf],
        "checkpoint": cp2_b_env,
        "checkpoint_txid": cp2_b_txid,
        "head_checkpoint": cp2_b_env,
        "head_checkpoint_txid": cp2_b_txid,
        "notary_act": n2_act_env,
        "target_smt_proof": sl.smt_prove({}, f"target:{target_id}|*"),
    }
    t_a3_ctrl = make_ticket(rel_ok_env, rel_ok_txid, [ne_equiv])
    t_a3_exp = make_ticket(rel_wrong_env, rel_ok_txid, [ne_equiv])

    j_ctrl = copy.deepcopy(j_seed)
    r_a3_ctrl = v.verify_artifact_ticket(t_a3_ctrl, pol, cv_b, journal=j_ctrl)
    cl_ctrl = j_ctrl.lookup_closure({"log_id": l2_id, "subject_kind": "log"}, legacy_key=l2_id)

    j_exp = copy.deepcopy(j_seed)
    r_a3_exp = v.verify_artifact_ticket(t_a3_exp, pol, cv_b, journal=j_exp)
    cl_exp = j_exp.lookup_closure({"log_id": l2_id, "subject_kind": "log"}, legacy_key=l2_id)

    assert (r_a3_ctrl.verdict, r_a3_ctrl.refusal_code) == ("REFUSE", "LOG_COMPROMISED") and cl_ctrl is not None, (r_a3_ctrl, cl_ctrl)
    assert (r_a3_exp.verdict, r_a3_exp.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID") and cl_exp is None, (r_a3_exp, cl_exp)
    print(f"  NEG_CTRL (valid release + equivocating log):     ({r_a3_ctrl.verdict}, {r_a3_ctrl.refusal_code}), journal_closure={cl_ctrl is not None}")
    print(f"  EXPLOIT_A3 (bad release + equivocating log):     ({r_a3_exp.verdict}, {r_a3_exp.refusal_code}), journal_closure={cl_exp is not None}  [closure suppressed!]")

    # ==================================================================
    # PART B: notarizations[] ordering masks CHAIN_MISMATCH & lifecycle-downgrade ARTIFACT_POLICY_DENIED
    # ==================================================================
    print("\n=== PART B: notarizations[] Ordering Masks CHAIN_MISMATCH & Lifecycle-Downgrade Denial ===")
    ne_bad = {"anchor_txid": n1_fail_txid, "notary_act": n1_bad_env}
    ne_mismatch = {"notary_act": n2_mismatch_env}
    ne_downgrade = {"anchor_txid": n1_fail_txid, "notary_act": n2_downgrade_env}

    # B1: CHAIN_MISMATCH (_PROPAGATE_HARD_ERRS!)
    r_b1_ctrl = v.verify_artifact_ticket(make_ticket(rel_ok_env, rel_ok_txid, [ne_mismatch, ne_bad]), pol, cv_b)
    r_b1_exp = v.verify_artifact_ticket(make_ticket(rel_ok_env, rel_ok_txid, [ne_bad, ne_mismatch]), pol, cv_b)
    assert (r_b1_ctrl.verdict, r_b1_ctrl.refusal_code) == ("REFUSE", "CHAIN_MISMATCH"), r_b1_ctrl
    assert (r_b1_exp.verdict, r_b1_exp.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_b1_exp
    print(f"  NEG_CTRL_B1 ([mismatch, bad]):                   ({r_b1_ctrl.verdict}, {r_b1_ctrl.refusal_code})")
    print(f"  EXPLOIT_B1  ([bad, mismatch]):                   ({r_b1_exp.verdict}, {r_b1_exp.refusal_code})  [masked CHAIN_MISMATCH!]")

    # B2: Lifecycle-downgrade ARTIFACT_POLICY_DENIED (D20-FIX-15(d))
    r_b2_ctrl = v.verify_artifact_ticket(make_ticket(rel_ok_env, rel_ok_txid, [ne_downgrade, ne_bad]), pol, cv_b)
    r_b2_exp = v.verify_artifact_ticket(make_ticket(rel_ok_env, rel_ok_txid, [ne_bad, ne_downgrade]), pol, cv_b)
    assert (r_b2_ctrl.verdict, r_b2_ctrl.refusal_code) == ("REFUSE", "ARTIFACT_POLICY_DENIED"), r_b2_ctrl
    assert (r_b2_exp.verdict, r_b2_exp.refusal_code) == ("REFUSE", "TICKET_PROOF_INVALID"), r_b2_exp
    print(f"  NEG_CTRL_B2 ([downgrade, bad]):                  ({r_b2_ctrl.verdict}, {r_b2_ctrl.refusal_code})")
    print(f"  EXPLOIT_B2  ([bad, downgrade]):                  ({r_b2_exp.verdict}, {r_b2_exp.refusal_code})  [masked ARTIFACT_POLICY_DENIED!]")

    print("\nALL S4-04 ASSERTIONS PASSED!")


if __name__ == "__main__":
    main()

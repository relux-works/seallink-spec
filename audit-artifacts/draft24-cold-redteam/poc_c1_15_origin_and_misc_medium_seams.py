#!/usr/bin/env python3
"""PoC C1-15 (F-18 MEDIUM & F-19 MEDIUM, Class I): Origin State-Machine Edge Bugs
and Consolidated Medium Protocol Consistency & Validation Seams.

Proves against unmodified SealLink v1.0.0-draft.24 (58ab5b5af4d1a8c1):
  F-18a (_check_b2_step3_activated_onchain:5912 Phase-1 vs post-loop desync):
    An update u1 at h=20 carrying link.origin == origin_id + an SSRF relay fails
    at until_h=20 (idx == last_idx -> _parse_update_value -> False), yet PASSES
    at until_h=30 after a benign renewal u2 (idx != last_idx ->
    _parse_update_value_jcs_only -> True).
  F-18b (verify_origin_and_status:6428 historical at_time=None live-tip fallback):
    Calling verify_origin_and_status(ward_bundle, chain, at_height=20, at_time=None)
    on a minor origin AFTER tip crosses opened_majority falls back to live-tip
    credible_utc_interval and refuses GUARDIAN_TRANSFER_PENDING (negative control:
    passing at_time=block_times["20"] cleanly resolves historical ward state!).
  F-19a (FencedJournal.check_continuity:1294 returns JOURNAL_LOST instead of
    JOURNAL_FENCED when witness_pos > pos):
    When external CAS witness advances ahead of a stale node (witness_pos > pos,
    write_token_active still True), check_continuity() returns JOURNAL_LOST
    instead of JOURNAL_FENCED (NC: write_token_active=False -> JOURNAL_FENCED).
  F-19b (verify_verdict:14897 accepts orphaned + non-Witness-W 0x03 tx):
    verify_verdict with anchor_txid pointing to an ORPHANED tx (block_hash not in
    chain.blocks) with empty/legacy witness (not Witness W!) returns ADMIT!
    (NC: wrong 0x03 commitment returns CHAIN_FRAME_INVALID.)
  F-19c (verify_wire_bytes(allow_untyped=True):2171 returns WIRE_STRING instead
    of WIRE_NOT_CANONICAL on non-canonical ClauseObject with LF in text):
    Unsorted ClauseObject `{"title":"t","text":"a\\nb"}` returns WIRE_STRING
    instead of WIRE_NOT_CANONICAL (NC: sorted `{"text":"a\\nb","title":"t"}`
    passes!).
  F-19d (_check_name_value_disjointness:3285 misses dormant {"p": H} with
    altered threshold m' != m reusing the exact same owner multisig keys):
    2-of-2 multisig owner_policy publishing link.grant = {"p": H(1-of-2 same
    keys)} returns True (SL-IDEN-003 bypass); NC: m'=2 returns False!
  F-19e (verify_log_checkpoint:11841,11863 ignores superfluous bogus consistency
    proof on cold start / non-catchup TEA.seq+1):
    Passing a garbage head_consistency_proof on a cold start (no ex_head) returns
    ADMIT! (NC: same bogus proof on warm ex_head seq=1->2 refuses
    CHAIN_FRAME_INVALID at line 11843.)
"""
import copy
import hashlib
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "tools"))

import seallink_ref as sl
import seallink_verifier as sv

NET = "main"
GEN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
BASE_TIME = 1_760_000_000


def _h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def _der_sig() -> str:
    return "30440220" + ("11" * 32) + "0220" + ("22" * 32) + "01"


def _mk_key(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    cpk = sl.compressed_pubkey(sk)
    xpk = sl.xonly_pubkey(sk)
    pol = {"kind": "key", "pk": cpk}
    spk = sl.compile_script_policy(pol)[0].hex()
    return {"cpk": cpk, "pol": pol, "sk": sk, "spk": spk, "xpk": xpk}


def _fu_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x52])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(b"\x22" * 20)
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x6D])
        + spk
    ).hex()


def _upd_script(name: str, val_str: str, owner_pol: dict) -> str:
    spk, _ = sl.compile_script_policy(owner_pol)
    return (
        bytes([0x53])
        + sl._push_data(name.encode("utf-8"))
        + sl._push_data(val_str.encode("utf-8"))
        + bytes([0x6D, 0x75])
        + spk
    ).hex()


def _base_chain(tip_h: int = 100) -> dict:
    blocks = {_h(f"blk-{h}"): h for h in range(1, tip_h + 1)}
    block_times = {str(h): BASE_TIME + h * 600 for h in range(1, tip_h + 1)}
    tip_hash = _h(f"blk-{tip_h}")
    tip_time = block_times[str(tip_h)]
    return {
        "best_header_height": tip_h,
        "block_times": block_times,
        "blocks": blocks,
        "clock_watermark": tip_time,
        "comparison_peers": [{"hash_at_tip": tip_hash, "healthy": True, "height": tip_h, "id": "p1"}],
        "credible_utc_interval": [tip_time - 30, tip_time + 30],
        "genesis": GEN,
        "in_ibd": False,
        "names": {},
        "network": NET,
        "node_reachable": True,
        "now": tip_time,
        "observation_bracket": {
            "consistent": True,
            "end": {"hash": tip_hash, "height": tip_h},
            "start": {"hash": tip_hash, "height": tip_h},
        },
        "tip_first_sight": tip_time,
        "tip_hash": tip_hash,
        "tip_header_time": tip_time,
        "tip_height": tip_h,
        "tip_median_time_past": tip_time - 60,
        "txindex": True,
        "txs": {},
    }


def main() -> int:
    assert sv.jsonschema_available(), "jsonschema Draft 2020-12 MUST be installed"
    v = sv.Tier1Verifier(NET, GEN, enforce_schemas=True, require_jsonschema=True)

    # =========================================================================
    # F-18a: _check_b2_step3_activated_onchain:5912 Phase-1 vs post-loop desync
    # =========================================================================
    cd = _base_chain(100)
    k_b2 = _mk_key("c1-15-b2")
    k_nostr = _mk_key("c1-15-nostr")
    oid_18a = _h("origin-18a")
    t0, t1, t2 = _h("18a-u0"), _h("18a-u1"), _h("18a-u2")
    # u1 sets link.origin == oid_18a PLUS invalid SSRF relay wss://127.0.0.1!
    u1_bad_val = sl.jcs_encode(
        {
            "link": {"origin": oid_18a},
            "nostr": {"names": {"_": k_nostr["xpk"]}, "relays": {k_nostr["xpk"]: ["wss://127.0.0.1"]}},
        }
    ).decode()
    u2_clean_val = sl.jcs_encode({"link": {"origin": oid_18a}}).decode()
    cd["names"]["id/b2-desync"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 30,
        "owner_policy": k_b2["pol"],
        "registration": {"txid": t0, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-10"),
                "confirmed_height": 10,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": _fu_script("id/b2-desync", "{}", k_b2["pol"]),
                "owner_authored": True,
                "owner_policy": k_b2["pol"],
                "prev_owner_sighash_all": True,
                "txid": t0,
                "value": "{}",
                "vout": 0,
            },
            {
                "block_hash": _h("blk-20"),
                "confirmed_height": 20,
                "op": "NAME_UPDATE",
                "output_script_hex": _upd_script("id/b2-desync", u1_bad_val, k_b2["pol"]),
                "owner_authored": True,
                "owner_policy": k_b2["pol"],
                "prev_input": {"sighash_bytes": [0x01], "txid": t0, "vout": 0, "witness_policy": k_b2["pol"]},
                "prev_owner_sighash_all": True,
                "txid": t1,
                "value": u1_bad_val,
                "vout": 0,
            },
            {
                "block_hash": _h("blk-30"),
                "confirmed_height": 30,
                "op": "NAME_UPDATE",
                "output_script_hex": _upd_script("id/b2-desync", u2_clean_val, k_b2["pol"]),
                "owner_authored": True,
                "owner_policy": k_b2["pol"],
                "prev_input": {"sighash_bytes": [0x01], "txid": t1, "vout": 0, "witness_policy": k_b2["pol"]},
                "prev_owner_sighash_all": True,
                "txid": t2,
                "value": u2_clean_val,
                "vout": 0,
            },
        ],
        "value": u2_clean_val,
    }
    ok_at20, _ = v._check_b2_step3_activated_onchain(
        "id/b2-desync", {"txid": t0, "vout": 0}, k_b2["spk"], oid_18a, 15, 20, sv.ChainView(cd), require_writer_at_until=False
    )
    ok_at30, _ = v._check_b2_step3_activated_onchain(
        "id/b2-desync", {"txid": t0, "vout": 0}, k_b2["spk"], oid_18a, 15, 30, sv.ChainView(cd), require_writer_at_until=False
    )
    assert ok_at20 is False and ok_at30 is True, f"F-18a expected (False, True), got {(ok_at20, ok_at30)}"

    # =========================================================================
    # F-18b: verify_origin_and_status(at_height=20, at_time=None) uses live-tip
    # credible_utc_interval -> refuses GUARDIAN_TRANSFER_PENDING after age 18!
    # =========================================================================
    cd_18b = _base_chain(100)
    k_reg_o, k_reg_c = _mk_key("18b-reg-o"), _mk_key("18b-reg-c")
    k_w_o, k_w_i = _mk_key("18b-w-o"), _mk_key("18b-w-i")
    k_d, k_a, k_ch, k_bs, k_ss = _mk_key("18b-d"), _mk_key("18b-a"), _mk_key("18b-ch"), _mk_key("18b-bs"), _mk_key("18b-ss")
    both_pol = {"keys": sl.canonical_branch_pair(k_d["cpk"], k_a["cpk"]), "kind": "branch", "template": "both_of_2"}
    both_spk = sl.compile_script_policy(both_pol)[0].hex()
    ftx = _h("18b-fund")
    cd_18b["txs"][ftx] = {
        "block_hash": _h("blk-1"),
        "block_time": cd_18b["block_times"]["1"],
        "confirmed_height": 1,
        "inputs": [],
        "outputs": {"0": {"script_pubkey_hex": k_reg_o["spk"], "value_sat": 100000}},
    }
    reg_tx_18b = _h("18b-reg")
    reg_nv = sl.jcs_encode({"link": {"cred": k_reg_c["xpk"]}}).decode()
    reg_fu = _fu_script("id/reg18b", reg_nv, k_reg_o["pol"])
    cd_18b["txs"][reg_tx_18b] = {
        "block_hash": _h("blk-2"),
        "block_time": cd_18b["block_times"]["2"],
        "confirmed_height": 2,
        "inputs": [{"prev_txid": ftx, "prev_vout": 0, "witness": [_der_sig(), k_reg_o["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": reg_fu, "value_sat": 10000}},
    }
    cd_18b["names"]["id/reg18b"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 2,
        "owner_policy": k_reg_o["pol"],
        "registration": {"txid": reg_tx_18b, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-2"),
                "confirmed_height": 2,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": reg_fu,
                "owner_authored": True,
                "owner_policy": k_reg_o["pol"],
                "prev_owner_sighash_all": True,
                "txid": reg_tx_18b,
                "value": reg_nv,
                "vout": 0,
            }
        ],
        "value": reg_nv,
    }
    iss_18b = {
        "name": "id/reg18b",
        "owner_policy": k_reg_o["pol"],
        "registration": {"txid": reg_tx_18b, "vout": 0},
        "role_policy": {"m": 1, "pks": [k_reg_c["xpk"]]},
    }
    bs_tx, ss_tx, rs_tx, ros_tx, vac_tx, bnd_tx, org_tx = (
        _h("18b-bs"), _h("18b-ss"), _h("18b-rs"), _h("18b-ros"), _h("18b-vac"), _h("18b-bnd"), _h("18b-org")
    )
    for txid, spk_h, sp in (
        (bs_tx, k_bs["spk"], bnd_tx), (ss_tx, k_ss["spk"], None),
        (rs_tx, both_spk, None), (ros_tx, both_spk, None), (vac_tx, both_spk, None),
    ):
        o0 = {"script_pubkey_hex": spk_h, "value_sat": 5000}
        if sp:
            o0["spent_by_txid"] = sp
        cd_18b["txs"][txid] = {
            "block_hash": _h("blk-4"),
            "block_time": cd_18b["block_times"]["4"],
            "confirmed_height": 4,
            "inputs": [{"prev_txid": ftx, "prev_vout": 0, "witness": [_der_sig(), k_reg_o["cpk"]]}],
            "outputs": {"0": o0},
        }
    # Majority occurred at h=50 (AFTER h=20, BEFORE tip h=100!)
    maj_t = cd_18b["block_times"]["50"]
    maj_salt = _h("18b-msalt")
    g_salt = _h("18b-gsalt")
    q1 = {"den": 1, "min": 1, "num": 1}
    orig_p = {
        "binding_seal": {"script_policy": k_bs["pol"], "txid": bs_tx, "vout": 0},
        "claims": {
            "intended_name": "id/minor18b",
            "intended_owner_policy": k_w_o["pol"],
            "majority_commitment": sl.clause_commit(maj_salt, {"majority_unix": maj_t}),
        },
        "genesis": GEN,
        "guardian_policy": {
            "appointment_delay_blocks": 10,
            "arbiter_pk": k_a["cpk"],
            "challenger_pk": k_ch["cpk"],
            "disposer_pk": k_d["cpk"],
            "quorums": {"contract_assent": q1, "custody_change": q1, "effect_grant": q1, "routine_read": q1},
            "revision": 1,
            "revision_size": 1,
            "roster_seal": {"script_policy": both_pol, "txid": ros_tx, "vout": 0},
            "slots": [
                {
                    "initial_guardian_commitment": sl.clause_commit(
                        g_salt, {"name": "id/g18b", "owner_policy": k_d["pol"], "registration": {"txid": _h("g18b"), "vout": 0}}
                    ),
                    "slot": 1,
                    "vacant_utxo": {"txid": vac_tx, "vout": 0},
                }
            ],
        },
        "issuer": iss_18b,
        "name_recovery": {
            "arbiter_pk": k_a["cpk"],
            "delay_blocks": 144,
            "disposer_pk": k_d["cpk"],
            "mode": "dual_party_delayed",
            "recovery_seal": {"script_policy": both_pol, "txid": rs_tx, "vout": 0},
        },
        "network": NET,
        "origin_class": "person",
        "request_sha256": _h("18b-req"),
        "status_seal": {"script_policy": k_ss["pol"], "txid": ss_tx, "vout": 0},
        "subject_initial_key": k_w_i["xpk"],
        "type": "seallink-origin/1",
    }
    orig_env = sl.sign_envelope(orig_p, [k_reg_c["sk"]])
    orig_id = sl.object_id(orig_p)
    cd_18b["txs"][org_tx] = {
        "block_hash": _h("blk-6"),
        "block_time": cd_18b["block_times"]["6"],
        "confirmed_height": 6,
        "inputs": [{"prev_txid": ftx, "prev_vout": 0, "witness": [_der_sig(), k_reg_o["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x09, sl.content_addr(orig_env)).hex(), "value_sat": 0}},
    }
    w_reg_tx = _h("18b-wreg")
    w_nv = sl.jcs_encode({"link": {"origin": orig_id}}).decode()
    w_fu = _fu_script("id/minor18b", w_nv, k_w_o["pol"])
    cd_18b["txs"][w_reg_tx] = {
        "block_hash": _h("blk-8"),
        "block_time": cd_18b["block_times"]["8"],
        "confirmed_height": 8,
        "inputs": [{"prev_txid": ftx, "prev_vout": 0, "witness": [_der_sig(), k_reg_o["cpk"]]}],
        "outputs": {"0": {"script_pubkey_hex": w_fu, "value_sat": 10000}},
    }
    cd_18b["names"]["id/minor18b"] = {
        "history_available": True,
        "history_truncated": False,
        "last_update_height": 8,
        "owner_policy": k_w_o["pol"],
        "registration": {"txid": w_reg_tx, "vout": 0},
        "updates": [
            {
                "block_hash": _h("blk-8"),
                "confirmed_height": 8,
                "firstupdate_self_funded": True,
                "op": "NAME_FIRSTUPDATE",
                "output_script_hex": w_fu,
                "owner_authored": True,
                "owner_policy": k_w_o["pol"],
                "prev_owner_sighash_all": True,
                "txid": w_reg_tx,
                "value": w_nv,
                "vout": 0,
            }
        ],
        "value": w_nv,
    }
    b1_18b = {
        "binding_mode": "initial",
        "genesis": GEN,
        "name": "id/minor18b",
        "network": NET,
        "origin_id": orig_id,
        "owner_policy": k_w_o["pol"],
        "registration": {"txid": w_reg_tx, "vout": 0},
        "seq": 1,
        "type": "seallink-name-binding/1",
    }
    cd_18b["txs"][bnd_tx] = {
        "block_hash": _h("blk-9"),
        "block_time": cd_18b["block_times"]["9"],
        "confirmed_height": 9,
        "inputs": [{"prev_txid": bs_tx, "prev_vout": 0, "witness": [_der_sig(), k_bs["cpk"]]}],
        "outputs": {
            "0": {
                "script_pubkey_hex": sl.encode_opreturn(0x0C, sl.object_id(b1_18b), reg_txid_hex=w_reg_tx, reg_vout=0).hex(),
                "value_sat": 0,
            }
        },
    }
    ob_18b = {
        "majority_salt_hex": maj_salt,
        "name_binding": b1_18b,
        "name_binding_txid": bnd_tx,
        "opened_majority_unix": maj_t,
        "origin": orig_env,
        "origin_anchor_txid": org_tx,
    }
    v_18b = sv.Tier1Verifier(
        NET, GEN, enforce_schemas=True, require_jsonschema=True,
        trusted_origin_issuer_pins=[{"name": "id/reg18b", "registration": {"txid": reg_tx_18b, "vout": 0}}],
    )
    st_18b_bug, err_18b_bug = v_18b.verify_origin_and_status(ob_18b, sv.ChainView(cd_18b), at_height=20, at_time=None)
    st_18b_nc, err_18b_nc = v_18b.verify_origin_and_status(
        ob_18b, sv.ChainView(cd_18b), at_height=20, at_time=cd_18b["block_times"]["20"]
    )
    assert st_18b_bug is None and err_18b_bug == "GUARDIAN_TRANSFER_PENDING", f"F-18b bug got {(st_18b_bug, err_18b_bug)}"
    assert err_18b_nc is None and st_18b_nc is not None and st_18b_nc["capacity"] == "ward", f"F-18b NC got {(st_18b_nc, err_18b_nc)}"

    # =========================================================================
    # F-19a: FencedJournal.check_continuity returns JOURNAL_LOST instead of
    # JOURNAL_FENCED when witness_pos > pos!
    # =========================================================================
    jid_19a = _h("c1-15-j19a")
    j_19a = sv.FencedJournal(jid_19a, write_token=1, chain_scope=(NET, GEN))
    j_19a.witness_pos = 5  # witness advanced ahead of local pos=0 (stale replica!)
    j_19a.witness_commitment = _h("witness-ahead-commit")
    err_19a = j_19a.check_continuity()
    assert err_19a == "JOURNAL_LOST", f"F-19a expected JOURNAL_LOST, got {err_19a}"
    # Negative Control F-19a: flipping write_token_active=False returns JOURNAL_FENCED
    j_19a.write_token_active = False
    assert j_19a.check_continuity() == "JOURNAL_FENCED"

    # =========================================================================
    # F-19b: verify_verdict:14897 accepts orphaned + non-Witness-W 0x03 tx!
    # =========================================================================
    k_p1, k_p2, k_mod = _mk_key("19b-p1"), _mk_key("19b-p2"), _mk_key("19b-mod")
    rules_h = _h("19b-rules")
    c_19b = {
        "clause_commitments": [sl.clause_commit(_h("19b-cs"), {"title": "Base"})],
        "contract_salt": _h("19b-salt"),
        "genesis": GEN,
        "moderation": {"moderator_key": k_mod["xpk"], "moderator_kind": "person", "rules_sha256": rules_h},
        "network": NET,
        "parties": [
            {"party_id": "p1", "role": "client", "signing_policy": {"m": 1, "pks": [k_p1["xpk"]]}},
            {"party_id": "p2", "role": "provider", "signing_policy": {"m": 1, "pks": [k_p2["xpk"]]}},
        ],
        "profile": "mail-v1",
        "type": "seallink-contract/1",
        "window": {"not_before_height": 10},
    }
    vp_19b = {
        "contract_id": sl.object_id(c_19b),
        "genesis": GEN,
        "grant_id": _h("19b-g"),
        "network": NET,
        "ordinal": 1,
        "request_salted_sha256": _h("19b-req"),
        "response_salted_sha256": _h("19b-resp"),
        "rules_sha256": rules_h,
        "tip_height": 100,
        "type": "seallink-verdict/1",
        "violated_rule": "rule-1",
    }
    v_19b_env = sl.sign_envelope(vp_19b, [k_mod["sk"]])
    orphan_03_tx = _h("19b-orphan-0x03")
    bad_03_tx = _h("19b-bad-0x03")
    cd_19b = _base_chain(100)
    cd_19b["txs"][orphan_03_tx] = {
        "block_hash": _h("ORPHANED-BLOCK-NOT-IN-CHAIN"),  # ORPHANED!
        "block_time": cd_19b["block_times"]["50"],
        "confirmed_height": 50,
        "inputs": [{"prev_txid": _h("missing-legacy-input"), "prev_vout": 0, "witness": []}],  # NOT Witness W!
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x03, sl.signing_digest(vp_19b).hex()).hex(), "value_sat": 0}},
    }
    cd_19b["txs"][bad_03_tx] = {
        "block_hash": _h("blk-50"),
        "block_time": cd_19b["block_times"]["50"],
        "confirmed_height": 50,
        "inputs": [],
        "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x03, _h("wrong")).hex(), "value_sat": 0}},
    }
    res_19b = v.verify_verdict(v_19b_env, c_19b, sv.ChainView(cd_19b), anchor_txid=orphan_03_tx)
    res_19b_nc = v.verify_verdict(v_19b_env, c_19b, sv.ChainView(cd_19b), anchor_txid=bad_03_tx)
    assert res_19b.verdict == "ADMIT", f"F-19b expected ADMIT on orphaned non-W 0x03, got {res_19b}"
    assert res_19b_nc.refusal_code == "CHAIN_FRAME_INVALID"

    # =========================================================================
    # F-19c: verify_wire_bytes(allow_untyped=True) returns WIRE_STRING instead
    # of WIRE_NOT_CANONICAL on unsorted ClauseObject with \n in text!
    # =========================================================================
    unsorted_clause = b'{"title":"t","text":"line1\\nline2"}'
    sorted_clause = b'{"text":"line1\\nline2","title":"t"}'
    ok_19c_bad, code_19c_bad = v.verify_wire_bytes(unsorted_clause, allow_untyped=True)
    ok_19c_nc, _ = v.verify_wire_bytes(sorted_clause, allow_untyped=True)
    assert ok_19c_bad is False and code_19c_bad == "WIRE_STRING", f"F-19c got {(ok_19c_bad, code_19c_bad)}"
    assert ok_19c_nc is True

    # =========================================================================
    # F-19d: _check_name_value_disjointness:3285 misses dormant {"p": H} with
    # altered threshold m'=1 != m=2 on 2-of-2 multisig owner_policy!
    # =========================================================================
    km1, km2 = _mk_key("19d-m1"), _mk_key("19d-m2")
    owner_ms_2of2 = {"kind": "multisig", "m": 2, "pks": sorted([km1["cpk"], km2["cpk"]])}
    x_sorted = sorted([km1["xpk"], km2["xpk"]])
    h_1of2 = hashlib.sha256(sl.jcs_encode({"m": 1, "pks": x_sorted})).hexdigest()
    h_2of2 = hashlib.sha256(sl.jcs_encode({"m": 2, "pks": x_sorted})).hexdigest()
    ok_19d_bypass = v._check_name_value_disjointness({"link": {"grant": {"p": h_1of2}}}, owner_ms_2of2)
    ok_19d_nc = v._check_name_value_disjointness({"link": {"grant": {"p": h_2of2}}}, owner_ms_2of2)
    assert ok_19d_bypass is True, "F-19d expected altered threshold m'=1 != m=2 to bypass SL-IDEN-003"
    assert ok_19d_nc is False, "NC F-19d expected m'=2 == m=2 to be rejected"

    # =========================================================================
    # F-19e: verify_log_checkpoint ignores bogus superfluous head_consistency_proof
    # on cold start (no ex_head)!
    # =========================================================================
    cd_19e = _base_chain(100)
    k_lo, k_lr, k_ls = _mk_key("19e-lo"), _mk_key("19e-lr"), _mk_key("19e-ls")
    ftx_e = _h("19e-fund")
    reg_e = _h("19e-reg")
    gen_e = _h("19e-gen")
    cp1_tx = _h("19e-cp1")
    cp2_tx = _h("19e-cp2")
    nv_e = sl.jcs_encode({"link": {"release": k_lr["xpk"]}}).decode()
    fu_e = _fu_script("id/log19e", nv_e, k_lo["pol"])
    iss_e = {
        "name": "id/log19e",
        "owner_policy": k_lo["pol"],
        "registration": {"txid": reg_e, "vout": 0},
        "role_policy": {"m": 1, "pks": [k_lr["xpk"]]},
    }
    lid_e = sl.compute_log_id(NET, GEN, "release", "id/log19e", {"txid": reg_e, "vout": 0}, {"txid": gen_e, "vout": 0})
    cp1_p = {
        "batch_count": 1, "batch_root": _h("19e-b1"), "checkpoints_root": sl.EMPTY_CHECKPOINTS_ROOT,
        "cumulative_entries_count": 1, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": {"txid": gen_e, "vout": 0}, "issuer": iss_e, "log_id": lid_e,
        "network": NET, "next_log_policy": k_ls["pol"], "next_log_vout": 1,
        "prev_log_outpoint": {"txid": gen_e, "vout": 0}, "role": "release", "seq": 1,
        "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp1_env = sl.sign_envelope(cp1_p, [k_lr["sk"]])
    sid1 = sl.checkpoint_state_id(cp1_p)
    cp2_p = {
        "batch_count": 1, "batch_root": _h("19e-b2"), "checkpoints_root": sl.ckpt_leaf(1, sid1).hex(),
        "cumulative_entries_count": 2, "denials_root": sl.SMT_EMPTY_ROOT, "genesis": GEN,
        "genesis_seal_outpoint": {"txid": gen_e, "vout": 0}, "issuer": iss_e, "log_id": lid_e,
        "network": NET, "next_log_policy": k_ls["pol"], "next_log_vout": 1,
        "prev_checkpoint_id": sid1, "prev_log_outpoint": {"txid": cp1_tx, "vout": 1},
        "role": "release", "seq": 2, "terminal": False, "type": "seallink-log-checkpoint/1",
    }
    cp2_env = sl.sign_envelope(cp2_p, [k_lr["sk"]])
    cd_19e["txs"] = {
        ftx_e: {"block_hash": _h("blk-1"), "block_time": cd_19e["block_times"]["1"], "confirmed_height": 1, "inputs": [], "outputs": {"0": {"script_pubkey_hex": k_lo["spk"], "value_sat": 100000}}},
        gen_e: {"block_hash": _h("blk-10"), "block_time": cd_19e["block_times"]["10"], "confirmed_height": 10, "inputs": [{"prev_txid": ftx_e, "prev_vout": 0, "witness": [_der_sig(), k_lo["cpk"]]}], "outputs": {"0": {"script_pubkey_hex": k_ls["spk"], "spent_by_txid": cp1_tx, "value_sat": 5000}}},
        cp1_tx: {"block_hash": _h("blk-20"), "block_time": cd_19e["block_times"]["20"], "confirmed_height": 20, "inputs": [{"prev_txid": gen_e, "prev_vout": 0, "witness": [_der_sig(), k_ls["cpk"]]}], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1_env)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": k_ls["spk"], "spent_by_txid": cp2_tx, "value_sat": 5000}}},
        cp2_tx: {"block_hash": _h("blk-30"), "block_time": cd_19e["block_times"]["30"], "confirmed_height": 30, "inputs": [{"prev_txid": cp1_tx, "prev_vout": 1, "witness": [_der_sig(), k_ls["cpk"]]}], "outputs": {"0": {"script_pubkey_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2_env)).hex(), "value_sat": 0}, "1": {"script_pubkey_hex": k_ls["spk"], "value_sat": 5000}}},
    }
    cd_19e["names"]["id/log19e"] = {
        "history_available": True, "history_truncated": False, "last_update_height": 5,
        "owner_policy": k_lo["pol"], "registration": {"txid": reg_e, "vout": 0},
        "updates": [{"block_hash": _h("blk-5"), "confirmed_height": 5, "firstupdate_self_funded": True, "op": "NAME_FIRSTUPDATE", "output_script_hex": fu_e, "owner_authored": True, "owner_policy": k_lo["pol"], "prev_owner_sighash_all": True, "txid": reg_e, "value": nv_e, "vout": 0}],
        "value": nv_e,
    }
    bogus_hcp = {"first": 999, "hashes": [_h("garbage")], "second": 1}  # blatantly invalid!
    j_cold = sv.FencedJournal(_h("19e-cold"), write_token=1, chain_scope=(NET, GEN))
    res_19e_cold = v.verify_log_checkpoint(cp2_env, cp2_tx, sv.ChainView(cd_19e), journal=j_cold, head_consistency_proof=bogus_hcp)
    assert res_19e_cold.verdict == "ADMIT", f"F-19e cold start expected ADMIT ignoring bogus proof, got {res_19e_cold}"
    # Negative Control F-19e: warm journal at seq=1 catches the exact same bogus proof!
    cd_19e_s1 = copy.deepcopy(cd_19e)
    cd_19e_s1["txs"][cp1_tx]["outputs"]["1"].pop("spent_by_txid", None)
    cd_19e_s1["txs"].pop(cp2_tx, None)
    j_warm = sv.FencedJournal(_h("19e-warm"), write_token=1, chain_scope=(NET, GEN))
    assert v.verify_log_checkpoint(cp1_env, cp1_tx, sv.ChainView(cd_19e_s1), journal=j_warm).verdict == "ADMIT"
    res_19e_nc = v.verify_log_checkpoint(cp2_env, cp2_tx, sv.ChainView(cd_19e), journal=j_warm, head_consistency_proof=bogus_hcp)
    assert res_19e_nc.refusal_code == "CHAIN_FRAME_INVALID", f"NC F-19e got {res_19e_nc}"

    print("[PASS] poc_c1_15_origin_and_misc_medium_seams:")
    print(f"  F-18a (Step-3 activation Phase-1 vs post-loop desync):    at20={ok_at20}, at30={ok_at30}")
    print(f"  F-18b (historical at_time=None live-tip majority brick):  at_time=None->{err_18b_bug} (NC at_time=bt[20]->{st_18b_nc['capacity']})")
    print(f"  F-19a (check_continuity witness_pos > pos):               {err_19a} instead of JOURNAL_FENCED")
    print(f"  F-19b (verify_verdict orphaned non-W 0x03 tx):            {res_19b.verdict} (NC wrong comm: {res_19b_nc.refusal_code})")
    print(f"  F-19c (unsorted ClauseObject w/ LF error code):           {code_19c_bad} instead of WIRE_NOT_CANONICAL (NC sorted: True)")
    print(f"  F-19d (SL-IDEN-003 dormant m'=1 != m=2 bypass):           bypass={ok_19d_bypass} (NC m'=2: {ok_19d_nc})")
    print(f"  F-19e (cold-start ignores bogus head_consistency_proof):  {res_19e_cold.verdict} (NC warm head: {res_19e_nc.refusal_code})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

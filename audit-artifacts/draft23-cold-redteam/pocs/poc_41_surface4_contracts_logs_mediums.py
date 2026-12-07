#!/usr/bin/env python3
"""PoC for F-41: Surface 4 Contracts & Logs Medium/Low Findings Bundle
(NEW-S4-01, NEW-S4-02, NEW-S4-04, NEW-S4-05, H4-03(3), H4-09(1, 2)).

Demonstrates:
  1. NEW-S4-01 [Class I MEDIUM] (SPEC-05:85 vs seallink_verifier.py:13995):
     verify_verdict hardcodes risk_class=1 (3600s) instead of Risk Class 2
     (5400s). tip_age=4000s returns REFUSE CHAIN_TIP_STALE, whereas negative
     control tip_age=3500s returns ADMIT.
  2. NEW-S4-02 [Class I MEDIUM] (seallink_verifier.py:9353-9364,10757-10768,
     12541,12624,12772-12776 vs L9128-9134,9189):
     verify_notary_act, verify_release, verify_log_checkpoint, and
     verify_credential(log_tracked) omit at_time=h_anchor_bt when calling
     verify_origin_and_status, diverging from verify_credential(eternal):
     - Minor at h_a (< maj), Adult at tip (> maj): eternal -> WARD_AUTONOMOUS_FORBIDDEN;
       notary/release/checkpoint -> GUARDIAN_TRANSFER_PENDING; log_tracked -> CHAIN_FRAME_INVALID.
     - Minor at h_a (< maj), tip interval straddles maj: eternal -> WARD_AUTONOMOUS_FORBIDDEN;
       notary/release/checkpoint -> GUARDIAN_TIME_BOUNDARY; log_tracked -> CHAIN_FRAME_INVALID.
  3. NEW-S4-04 [Class I MEDIUM/LOW] (seallink_verifier.py:1225,8963-9021):
     (a) FencedJournal.record_closure ignores min_log_root_height and drops a
     broader pre-break log_seal closure (cutoff=120, no min_log_root_height)
     when a narrower post-break closure (cutoff=100, min_log_root_height=100)
     is stored (neg ctrl: cutoff=90 overwrites).
     (b) verify_contract_assents(c, [], None, stale_chain) skips
     check_chain_observation and returns CONTRACT_ASSENT_INVALID instead of
     CHAIN_TIP_STALE (neg ctrl: non-empty assents on same stale chain returns
     CHAIN_TIP_STALE).
  4. NEW-S4-05 [Class I LOW] (SPEC-05:218(iv); seallink_verifier.py:11847-11855):
     verify_log_fraud _resolve_rec_b_height discards inc_err: direct
     _verify_state_record_inclusion_height returns (None, CHAIN_TX_CONSTRUCTION, None),
     while verify_log_fraud collapses it to REFUSE CHAIN_FRAME_INVALID (neg ctrl:
     valid Profile-W tx2 returns ADMIT).
  5. H4-03(3) [Class I LOW] (schemas/log.schema.json:477,517,589):
     65537-byte on-chain committed cp_next_raw_hex fails schema maxLength
     (131072 hex chars) with REFUSE WIRE_MEMBER, creating a dead zone (neg
     ctrl: 65536-byte committed preimage returns ADMIT LOG_COMPROMISED).
  6. H4-09(1, 2) [Class I LOW / Class II MEDIUM]:
     (a) H4-09(1) (seallink_verifier.py:16089-16090): Multi-clause window
     intersection rejects valid mail/read in [749910, 749990) with
     CONTRACT_TERMS_MISMATCH due to unrelated mail/send clause [750000, 750500)
     (neg ctrl: mail/read in intersection [750010, 750190) returns None).
     (b) H4-09(2) (SPEC-05:144 vs SPEC-06:120-121; seallink_verifier.py:16507):
     notary_mode=="optional_stop" without notary_act returns ADMIT, vs
     negative control notary_mode=="required_act" returning REFUSE NOTARY_REQUIRED.
"""

from pathlib import Path
import copy
import json
import sys

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

assert sv.jsonschema_available(), "Draft 2020-12 jsonschema required"


def h32(s: str) -> str:
    return sl.sha256(s.encode()).hex()


def bh(h: int) -> str:
    return h32(f"blk:{h}")


def kp(label: str) -> dict:
    sk = sl.deterministic_privkey(label)
    pk33 = sl.compressed_pubkey(sk)
    pol = {"kind": "key", "pk": pk33}
    return {
        "sk": sk,
        "xonly": sl.xonly_pubkey(sk),
        "pk33": pk33,
        "pol": pol,
        "spk": sl.compile_script_policy(pol)[0].hex(),
    }


def make_chain(genesis: str, tip_h: int = 750000, now: int = 1770000000) -> dict:
    blks = {bh(h): h for h in range(tip_h - 1000, tip_h + 1)}
    btimes = {str(h): now - (tip_h - h) * 600 for h in range(tip_h - 1000, tip_h + 1)}
    fk = kp("f41-funder")
    ftx = h32("f41-fund-tx")
    return {
        "network": "main",
        "genesis": genesis,
        "tip_height": tip_h,
        "tip_hash": bh(tip_h),
        "tip_header_time": now - 60,
        "tip_first_sight": now - 30,
        "now": now,
        "clock_watermark": now - 100,
        "tip_median_time_past": now - 300,
        "credible_utc_interval": [now - 10, now + 10],
        "best_header_height": tip_h,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "observation_bracket": {
            "consistent": True,
            "start": {"height": tip_h, "hash": bh(tip_h)},
            "end": {"height": tip_h, "hash": bh(tip_h)},
        },
        "comparison_peers": [
            {"id": "p1", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
            {"id": "p2", "height": tip_h, "hash_at_tip": bh(tip_h), "healthy": True},
        ],
        "blocks": blks,
        "block_times": btimes,
        "names": {},
        "txs": {
            ftx: {
                "block_hash": bh(tip_h - 900),
                "block_time": btimes[str(tip_h - 900)],
                "confirmed_height": tip_h - 900,
                "outputs": {"0": {"script_pubkey_hex": fk["spk"], "value_sat": 1000000}},
            }
        },
        "_ftx": ftx,
        "_fk": fk,
    }


def winp(ch: dict, prev_txid: str = None, prev_vout: int = 0, key: dict = None, sighash: int = 0x01) -> dict:
    ptx = prev_txid or ch["_ftx"]
    ki = key or ch["_fk"]
    return sv.make_segwit_input(
        ptx, prev_vout, sighash=sighash, witness_extra=[ki["pk33"]], prevout_script_pubkey_hex=ki["spk"]
    )


def add_tx(ch: dict, txid: str, h: int, outputs: dict, inputs: list = None, opreturn_hex: str = None) -> None:
    outs = copy.deepcopy(outputs)
    if opreturn_hex is not None and "0" not in outs:
        outs["0"] = {"script_pubkey_hex": opreturn_hex, "value_sat": 0}
    ch["txs"][txid] = {
        "block_hash": bh(h),
        "block_time": ch["block_times"][str(h)],
        "confirmed_height": h,
        "inputs": inputs if inputs is not None else [winp(ch)],
        "outputs": outs,
    }


def clean(ch: dict) -> sv.ChainView:
    return sv.ChainView({k: v for k, v in ch.items() if not k.startswith("_")})


def add_name(ch: dict, name: str, reg: dict, owner_k: dict, val_obj: dict, first_h: int = 749100, upd_h: int = 749200) -> dict:
    rec = sv.make_name_history(name, reg, owner_k["pol"], val_obj, first_height=first_h, update_height=upd_h)
    for u in rec["updates"]:
        uh = u.get("confirmed_height")
        if uh is not None:
            u["block_hash"] = bh(uh)
            u["block_time"] = ch["block_times"][str(uh)]
    ch["names"][name] = rec
    return rec


def main() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    GEN = v.pinned_genesis
    rm_h32, rm_kp, spk_hex = rm._h32, rm._kp, rm._spk_hex

    # ==================== 1. NEW-S4-01: verify_verdict Risk Class 1 (3600s) vs SPEC-05:85 Risk Class 2 (5400s) ====================
    ch1 = make_chain(GEN)
    ka_o, ka_g, kb_g, km, k_cseal = kp("f41-ao"), kp("f41-ag"), kp("f41-bg"), kp("f41-mod"), kp("f41-cs")
    reg_a = {"txid": h32("f41-rega"), "vout": 0}
    add_name(ch1, "id/alice", reg_a, ka_o, {"link": {"grant": ka_g["xonly"]}})
    cseal_tx = h32("f41-cseal")
    add_tx(ch1, cseal_tx, 749800, {"0": {"script_pubkey_hex": k_cseal["spk"], "value_sat": 1000}})
    cl_salt = h32("f41-cl-salt")
    cl_obj = {"text": "Contract terms", "title": "T"}
    c_mod = {
        "clause_commitments": [sl.clause_commit(cl_salt, cl_obj)],
        "contract_salt": h32("f41-c-salt"),
        "genesis": GEN,
        "moderation": {"moderator_key": km["xonly"], "moderator_kind": "person", "rules_sha256": h32("f41-rules")},
        "network": "main",
        "parties": [
            {"name_pin": {"name": "id/alice", "owner_policy": ka_o["pol"], "registration": reg_a}, "party_id": "p1", "role": "client", "signing_policy": {"m": 1, "pks": [ka_g["xonly"]]}},
            {"party_id": "p2", "role": "worker", "signing_policy": {"m": 1, "pks": [kb_g["xonly"]]}},
        ],
        "profile": "agent/session",
        "seal": {"script_policy": k_cseal["pol"], "txid": cseal_tx, "vout": 0},
        "type": "seallink-contract/1",
        "window": {"not_before_height": 749900, "not_after_height": 750500},
    }
    c_mod_id = sl.object_id(c_mod)
    verd = sl.sign_envelope(
        {
            "contract_id": c_mod_id,
            "genesis": GEN,
            "grant_id": h32("f41-g1"),
            "network": "main",
            "ordinal": 1,
            "request_salted_sha256": h32("f41-req"),
            "response_salted_sha256": h32("f41-resp"),
            "rules_sha256": h32("f41-rules"),
            "tip_height": 750000,
            "type": "seallink-verdict/1",
            "violated_rule": "rule-1",
        },
        [km["sk"]],
    )
    ch1_4000 = copy.deepcopy(ch1)
    ch1_4000["tip_header_time"] = ch1["now"] - 4000  # 3600 < 4000 <= 5400
    ch1_4000["tip_first_sight"] = ch1["now"] - 4000
    ch1_3500 = copy.deepcopy(ch1)
    ch1_3500["tip_header_time"] = ch1["now"] - 3500  # <= 3600
    ch1_3500["tip_first_sight"] = ch1["now"] - 3500

    r_v4000 = v.verify_verdict(verd, c_mod, clean(ch1_4000))
    r_v3500 = v.verify_verdict(verd, c_mod, clean(ch1_3500))
    print(f"NEW-S4-01 verify_verdict tip_age=4000s (RC2=5400s): {r_v4000.verdict} {r_v4000.refusal_code}")
    print(f"NEW-S4-01 Neg ctrl tip_age=3500s (<=3600s):         {r_v3500.verdict} {r_v3500.refusal_code}")
    assert r_v4000.verdict == "REFUSE" and r_v4000.refusal_code == "CHAIN_TIP_STALE", r_v4000
    assert r_v3500.verdict == "ADMIT", r_v3500

    # ==================== 2. NEW-S4-02: Missing at_time=h_anchor_bt across 4 entrypoints ====================
    ofx = rm._base_origin_fixture()
    vo = sv.Tier1Verifier(trusted_origin_issuer_pins=ofx["trusted_origin_issuer_pins"])
    maj = ofx["_maj_unix"]
    ch_o = copy.deepcopy(ofx["chain"])
    ob = ofx["origin_bundle"]
    w_bind = ob["name_binding"]
    w_name, w_reg, w_opol = w_bind["name"], w_bind["registration"], w_bind["owner_policy"]
    k_cred, k_not, k_rel = rm_kp("f41-w-cred"), rm_kp("f41-w-not"), rm_kp("f41-w-rel")
    w_nrec = ch_o["names"][w_name]
    last_u = w_nrec["updates"][-1]
    val_key = "value_json" if "value_json" in last_u else "value"
    raw_v = last_u.get(val_key, "{}")
    new_val = json.loads(raw_v) if isinstance(raw_v, str) else copy.deepcopy(raw_v)
    new_val["link"] = {"cred": k_cred["xonly"], "notary": k_not["xonly"], "release": k_rel["xonly"]}
    last_u[val_key] = json.dumps(new_val, separators=(",", ":"), sort_keys=True) if isinstance(raw_v, str) else new_val

    h_a = last_u["confirmed_height"] + 20
    bt_before_maj = maj - 50000
    w_pin_c = {"name": w_name, "registration": w_reg, "owner_policy": w_opol, "role_policy": {"m": 1, "pks": [k_cred["xonly"]]}}
    w_pin_n = {"name": w_name, "registration": w_reg, "owner_policy": w_opol, "role_policy": {"m": 1, "pks": [k_not["xonly"]]}}
    w_pin_r = {"name": w_name, "registration": w_reg, "owner_policy": w_opol, "role_policy": {"m": 1, "pks": [k_rel["xonly"]]}}

    ch_adult = copy.deepcopy(ch_o)
    ch_adult.setdefault("block_times", {})[str(h_a)] = bt_before_maj
    cred_env = sl.sign_envelope(
        {
            "claims": {"note": "pre-majority"},
            "credential_kind": "org.example/test-v1",
            "genesis": GEN,
            "issued_at": bt_before_maj - 100,
            "issuer": w_pin_c,
            "lifecycle": "eternal",
            "network": "main",
            "not_before_height": h_a - 5,
            "subject": {"key": rm_kp("f41-subj")["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        },
        [k_cred["sk"]],
    )
    cred_tx = rm_h32("f41-cred-tx")
    ch_adult["txs"][cred_tx] = {"confirmed_height": h_a, "block_time": bt_before_maj, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(cred_env)).hex(), "outputs": {}}

    not_env = sl.sign_envelope(
        {
            "act_kind": "certified-copy",
            "attested_at": bt_before_maj - 100,
            "details": {"kind": "certified-copy", "media_type": "text/plain", "original_sha256": rm_h32("f41-doc")},
            "genesis": GEN,
            "lifecycle": "eternal",
            "network": "main",
            "notary": w_pin_n,
            "target_sha256": rm_h32("f41-doc"),
            "tip_hash": ch_adult["tip_hash"],
            "tip_height": h_a - 5,
            "type": "seallink-notary/1",
        },
        [k_not["sk"]],
    )
    not_tx = rm_h32("f41-not-tx")
    ch_adult["txs"][not_tx] = {"confirmed_height": h_a, "block_time": bt_before_maj, "opreturn_hex": sl.encode_opreturn(0x04, sl.content_addr(not_env)).hex(), "outputs": {}}

    art_id = {"digest": rm_h32("f41-art"), "scheme": "sha256"}
    rel_env = sl.sign_envelope(
        {
            "artifact_identity": art_id,
            "genesis": GEN,
            "issuer": w_pin_r,
            "lifecycle": "eternal",
            "network": "main",
            "product_id": "org.example/app",
            "release_seq": 1,
            "released_at": bt_before_maj - 100,
            "target_sha256": sl.artifact_target_id(art_id),
            "type": "seallink-release/1",
            "version_str": "1.0.0",
        },
        [k_rel["sk"]],
    )
    rel_tx = rm_h32("f41-rel-tx")
    ch_adult["txs"][rel_tx] = {"confirmed_height": h_a, "block_time": bt_before_maj, "opreturn_hex": sl.encode_opreturn(0x09, sl.content_addr(rel_env)).hex(), "outputs": {}}

    k_wseal = rm_kp("f41-wseal")
    w_spol = {"kind": "key", "pk": k_wseal["comp"]}
    w_gen = {"txid": rm_h32("f41-wgen"), "vout": 0}
    w_lid = sl.compute_log_id("main", GEN, "cred", w_name, w_reg, w_gen)
    lt_cred = sl.sign_envelope(
        {
            "claims": {"note": "pre-majority-lt"},
            "credential_kind": "org.example/test-v1",
            "genesis": GEN,
            "issued_at": bt_before_maj - 100,
            "issuer": w_pin_c,
            "lifecycle": "log_tracked",
            "log_id": w_lid,
            "network": "main",
            "not_before_height": h_a - 5,
            "subject": {"key": rm_kp("f41-subj")["xonly"], "mode": "key"},
            "type": "seallink-credential/1",
        },
        [k_cred["sk"]],
    )
    lt_leaf = sl.log_entry_digest(0x01, sl.content_addr(lt_cred))
    b_root_w, b_proofs_w = sl.build_merkle_tree([lt_leaf])
    cp_w = sl.sign_envelope(
        {
            "batch_count": 1,
            "batch_root": b_root_w,
            "checkpoints_root": "00" * 32,
            "cumulative_entries_count": 1,
            "denials_root": sl.smt_root({}),
            "genesis": GEN,
            "genesis_seal_outpoint": w_gen,
            "issuer": w_pin_c,
            "log_id": w_lid,
            "network": "main",
            "next_log_policy": w_spol,
            "next_log_vout": 1,
            "prev_log_outpoint": w_gen,
            "role": "cred",
            "seq": 1,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        },
        [k_cred["sk"]],
    )
    cp_w_tx = rm_h32("f41-wcp1")
    ch_adult["txs"][rm_h32("f41-wfund")] = {"confirmed_height": h_a - 15, "block_time": bt_before_maj - 5000, "outputs": {"0": {"script_pubkey_hex": spk_hex(w_spol)}}}
    ch_adult["txs"][w_gen["txid"]] = {"confirmed_height": h_a - 5, "block_time": bt_before_maj - 1000, "inputs": [sv.make_segwit_input(rm_h32("f41-wfund"), 0, witness_extra=[k_wseal["comp"]])], "outputs": {"0": {"script_pubkey_hex": spk_hex(w_spol), "spent_by_txid": cp_w_tx}}}
    ch_adult["txs"][cp_w_tx] = {"confirmed_height": h_a, "block_time": bt_before_maj, "inputs": [sv.make_segwit_input(w_gen["txid"], 0, witness_extra=[k_wseal["comp"]])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp_w)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(w_spol)}}}
    lt_ctx = {"batch_proof": b_proofs_w[lt_leaf], "checkpoint": cp_w, "checkpoint_txid": cp_w_tx, "smt_proof": sl.smt_prove({}, "cred:" + sl.object_id(lt_cred["payload"]) + "|*")}

    rm.normalize_chain_fixture(ch_adult, materialize_opreturn=False)
    t_adult = maj + 100000
    ch_adult["now"] = t_adult + 10
    ch_adult["tip_header_time"] = t_adult
    ch_adult["tip_first_sight"] = t_adult + 5
    ch_adult["tip_median_time_past"] = t_adult - 5
    ch_adult["clock_watermark"] = t_adult - 1000
    ch_adult["credible_utc_interval"] = [t_adult, t_adult + 20]
    cv_adult = sv.ChainView(ch_adult)

    c_a_cred = vo.verify_credential(cred_env, cred_tx, cv_adult, issuer_origin_bundle=ob).refusal_code
    c_a_not = vo.verify_notary_act(not_env, not_tx, cv_adult, origin_bundle=ob).refusal_code
    c_a_rel = vo.verify_release(rel_env, cv_adult, anchor_txid=rel_tx, origin_bundle=ob).refusal_code
    c_a_cp = vo.verify_log_checkpoint(cp_w, cp_w_tx, cv_adult, origin_bundle=ob).refusal_code
    c_a_lt = vo.verify_credential(lt_cred, None, cv_adult, log_ctx=lt_ctx, issuer_origin_bundle=ob).refusal_code
    print(f"NEW-S4-02(A) adult tip: eternal={c_a_cred}, notary={c_a_not}, release={c_a_rel}, cp={c_a_cp}, log_tracked={c_a_lt}")
    assert c_a_cred == "WARD_AUTONOMOUS_FORBIDDEN"
    assert c_a_not == "GUARDIAN_TRANSFER_PENDING"
    assert c_a_rel == "GUARDIAN_TRANSFER_PENDING"
    assert c_a_cp == "GUARDIAN_TRANSFER_PENDING"
    assert c_a_lt == "CHAIN_FRAME_INVALID"

    ch_strad = copy.deepcopy(ch_adult)
    ch_strad["credible_utc_interval"] = [maj - 100, maj + 100]
    cv_strad = sv.ChainView(ch_strad)
    c_b_cred = vo.verify_credential(cred_env, cred_tx, cv_strad, issuer_origin_bundle=ob).refusal_code
    c_b_not = vo.verify_notary_act(not_env, not_tx, cv_strad, origin_bundle=ob).refusal_code
    c_b_rel = vo.verify_release(rel_env, cv_strad, anchor_txid=rel_tx, origin_bundle=ob).refusal_code
    c_b_cp = vo.verify_log_checkpoint(cp_w, cp_w_tx, cv_strad, origin_bundle=ob).refusal_code
    c_b_lt = vo.verify_credential(lt_cred, None, cv_strad, log_ctx=lt_ctx, issuer_origin_bundle=ob).refusal_code
    print(f"NEW-S4-02(B) straddle:  eternal={c_b_cred}, notary={c_b_not}, release={c_b_rel}, cp={c_b_cp}, log_tracked={c_b_lt}")
    assert c_b_cred == "WARD_AUTONOMOUS_FORBIDDEN"
    assert c_b_not == "GUARDIAN_TIME_BOUNDARY"
    assert c_b_rel == "GUARDIAN_TIME_BOUNDARY"
    assert c_b_cp == "GUARDIAN_TIME_BOUNDARY"
    assert c_b_lt == "CHAIN_FRAME_INVALID"

    # ==================== 3. NEW-S4-04: FencedJournal.record_closure & verify_contract_assents([]) ====================
    j_ls = sv.FencedJournal(h32("f41-j-ls"), chain_scope=("main", GEN))
    j_ls.record_closure(
        {"cutoff_height": 100, "min_log_root_height": 100, "name": "id/iss", "registration": reg_a, "subject_kind": "log_seal"},
        "CRED_ISSUER_CLOSED",
        observed_at=ch1["now"],
        observed_height=750000,
    )
    # Recording broader pre-break log_seal closure (cutoff=120, NO min_log_root_height) is DROPPED!
    res_broader = j_ls.record_closure(
        {"cutoff_height": 120, "name": "id/iss", "registration": reg_a, "subject_kind": "log_seal"},
        "CRED_ISSUER_CLOSED",
        observed_at=ch1["now"],
        observed_height=750000,
    )
    stored_ls = j_ls.lookup_closure({"name": "id/iss", "registration": reg_a, "subject_kind": "log_seal"}, cause="CRED_ISSUER_CLOSED")
    # Negative control: earlier cutoff_height=90 DOES overwrite
    res_earlier = j_ls.record_closure(
        {"cutoff_height": 90, "name": "id/iss", "registration": reg_a, "subject_kind": "log_seal"},
        "CRED_ISSUER_CLOSED",
        observed_at=ch1["now"],
        observed_height=750000,
    )
    print(f"NEW-S4-04(a) record_closure broader(h_c=120, no min_rh) dropped: wrote={res_broader is not None}, stored_min_rh={stored_ls['subject'].get('min_log_root_height')}; neg ctrl h_c=90 wrote={res_earlier is not None}")
    assert res_broader is None and stored_ls["subject"].get("min_log_root_height") == 100
    assert res_earlier is not None

    ch_stale = copy.deepcopy(ch1)
    ch_stale["tip_header_time"] = ch1["now"] - 99999
    ch_stale["tip_first_sight"] = ch1["now"] - 99999
    r_ca_empty = v.verify_contract_assents(c_mod, [], None, clean(ch_stale))
    a_p1 = sl.sign_envelope(
        {
            "expires_at": ch1["now"] + 3600,
            "genesis": GEN,
            "issued_at": ch1["now"] - 10,
            "network": "main",
            "nonce": h32("f41-a1"),
            "party_id": "p1",
            "party_name": "id/alice",
            "party_role": "client",
            "target_id": c_mod_id,
            "target_type": "seallink-contract/1",
            "type": "seallink-assent/1",
        },
        [ka_g["sk"]],
    )
    r_ca_nonempty = v.verify_contract_assents(c_mod, [a_p1], None, clean(ch_stale))
    print(f"NEW-S4-04(b) verify_contract_assents([], stale): {r_ca_empty.refusal_code}; neg ctrl non-empty stale: {r_ca_nonempty.refusal_code}")
    assert r_ca_empty.verdict == "REFUSE" and r_ca_empty.refusal_code == "CONTRACT_ASSENT_INVALID", r_ca_empty
    assert r_ca_nonempty.verdict == "REFUSE" and r_ca_nonempty.refusal_code == "CHAIN_TIP_STALE", r_ca_nonempty

    # ==================== 4. NEW-S4-05: _resolve_rec_b_height collapses CHAIN_TX_CONSTRUCTION -> CHAIN_FRAME_INVALID ====================
    l_own, l_not, l_seal = rm_kp("f41-s5-own"), rm_kp("f41-s5-not"), rm_kp("f41-s5-seal")
    l_opol = {"kind": "key", "pk": l_own["comp"]}
    l_spol = {"kind": "key", "pk": l_seal["comp"]}
    l_reg = {"txid": rm_h32("f41-s5-reg"), "vout": 0}
    l_pin = {"name": "id/log5b", "owner_policy": l_opol, "registration": l_reg, "role_policy": {"m": 1, "pks": [l_not["xonly"]]}}
    gen_op = {"txid": rm_h32("f41-s5-gen"), "vout": 0}
    lid = sl.compute_log_id("main", GEN, "notary", "id/log5b", l_reg, gen_op)
    k_rec = "act:" + rm_h32("f41-s5-act") + "|*"
    rec1 = sl.sign_envelope({"denial_key": k_rec, "genesis": GEN, "issued_at": 1795210000, "issuer": l_pin, "log_id": lid, "network": "main", "reason_code": "revoked", "role": "notary", "state_seq": 1, "type": "seallink-log-revocation/1"}, [l_not["sk"]])
    r1_id = sl.content_addr(rec1)
    r1_leaf = sl.log_entry_digest(0x02, r1_id)
    bad_rec = sl.sign_envelope({"denial_key": k_rec, "genesis": GEN, "issued_at": 1795210100, "issuer": l_pin, "log_id": lid, "network": "main", "prev_record_id": sl.object_id(rec1["payload"]), "reason_code": "reinstated", "role": "notary", "state_seq": 2, "type": "seallink-log-reinstatement/1"}, [rm_kp("f41-wrong")["sk"]])
    bad_id = sl.content_addr(bad_rec)
    bad_leaf = sl.log_entry_digest(0x03, bad_id)
    smt1_map = {k_rec: r1_id}
    smt_bad_map = {k_rec: bad_id}

    def mk_cp(seq, prev_op, prev_sid, smt_root, batch_list, cl_bytes, cum):
        b_root, b_proofs = sl.build_merkle_tree(batch_list)
        p = {
            "batch_count": len(batch_list),
            "batch_root": b_root,
            "checkpoints_root": sl.rfc9162_mth(cl_bytes).hex() if cl_bytes else ("00" * 32),
            "cumulative_entries_count": cum,
            "denials_root": smt_root,
            "genesis": GEN,
            "genesis_seal_outpoint": gen_op,
            "issuer": l_pin,
            "log_id": lid,
            "network": "main",
            "next_log_policy": l_spol,
            "next_log_vout": 1,
            "prev_log_outpoint": prev_op,
            "role": "notary",
            "seq": seq,
            "terminal": False,
            "type": "seallink-log-checkpoint/1",
        }
        if prev_sid is not None:
            p["prev_checkpoint_id"] = prev_sid
        env = sl.sign_envelope(p, [l_not["sk"]])
        return env, sl.checkpoint_state_id(p), b_proofs

    tx1, tx2, tx3 = rm_h32("f41-s5-t1"), rm_h32("f41-s5-t2"), rm_h32("f41-s5-t3")
    cp1, sid1, _ = mk_cp(1, gen_op, None, sl.smt_root(smt1_map), [r1_leaf], [], 1)
    c1 = sl.ckpt_leaf(1, sid1)
    cp2, sid2, bp2 = mk_cp(2, {"txid": tx1, "vout": 1}, sid1, sl.smt_root(smt_bad_map), [bad_leaf], [c1], 2)
    c2 = sl.ckpt_leaf(2, sid2)
    cl2 = [c1, c2]
    cp3, sid3, _ = mk_cp(3, {"txid": tx2, "vout": 1}, sid2, sl.smt_root(smt_bad_map), [r1_leaf], cl2, 3)

    ch5_ok = {
        "network": "main",
        "genesis": GEN,
        "tip_height": 750000,
        "tip_hash": rm_h32("f41-s5-tip"),
        "tip_header_time": 1795220000,
        "tip_median_time_past": 1795219995,
        "tip_first_sight": 1795220005,
        "now": 1795220010,
        "clock_watermark": 1795219000,
        "in_ibd": False,
        "txindex": True,
        "node_reachable": True,
        "best_header_height": 750000,
        "observation_bracket": {"consistent": True, "start": {"height": 750000, "hash": rm_h32("f41-s5-tip")}, "end": {"height": 750000, "hash": rm_h32("f41-s5-tip")}},
        "credible_utc_interval": [1795220000, 1795220020],
        "comparison_peers": [{"id": "p1", "healthy": True, "height": 750000, "hash_at_tip": rm_h32("f41-s5-tip")}],
        "blocks": {rm_h32("f41-s5-tip"): 750000},
        "names": {"id/log5b": sv.make_name_history("id/log5b", l_reg, l_opol, {"link": {"notary": l_not["xonly"]}}, first_height=748000, update_height=748500)},
        "txs": {
            rm_h32("f41-s5-fund"): {"confirmed_height": 749000, "outputs": {"0": {"script_pubkey_hex": spk_hex(l_spol)}}},
            gen_op["txid"]: {"confirmed_height": 749100, "inputs": [sv.make_segwit_input(rm_h32("f41-s5-fund"), 0, witness_extra=[l_seal["comp"]])], "outputs": {"0": {"script_pubkey_hex": spk_hex(l_spol), "spent_by_txid": tx1}}},
            tx1: {"confirmed_height": 749200, "inputs": [sv.make_segwit_input(gen_op["txid"], 0, witness_extra=[l_seal["comp"]])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp1)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(l_spol), "spent_by_txid": tx2}}},
            tx2: {"confirmed_height": 749300, "inputs": [sv.make_segwit_input(tx1, 1, witness_extra=[l_seal["comp"]])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp2)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(l_spol), "spent_by_txid": tx3}}},
            tx3: {"confirmed_height": 749400, "inputs": [sv.make_segwit_input(tx2, 1, witness_extra=[l_seal["comp"]])], "opreturn_hex": sl.encode_opreturn(0x14, sl.content_addr(cp3)).hex(), "outputs": {"1": {"script_pubkey_hex": spk_hex(l_spol)}}},
        },
    }
    rm.normalize_chain_fixture(ch5_ok, materialize_opreturn=False)
    ch5_bad = copy.deepcopy(ch5_ok)
    ch5_bad["txs"][tx2]["inputs"] = [
        {"prev_txid": tx1, "prev_vout": 1, "sighash_bytes": [0x82], "witness": ["3044" + "01" * 68, l_seal["comp"]]}
    ]
    rm.normalize_chain_fixture(ch5_bad, materialize_opreturn=False)
    ch5_bad["txs"][tx2]["inputs"][0]["sighash_bytes"] = [0x82]
    ch5_bad["txs"][tx2]["inputs"][0]["witness_ok"] = False

    tea2 = {
        "checkpoint_state_id": sid2,
        "checkpoint_txid": tx2,
        "denials_root": sl.smt_root(smt_bad_map),
        "genesis_seal_outpoint": gen_op,
        "issuer_name": "id/log5b",
        "issuer_registration": l_reg,
        "log_id": lid,
        "next_log_policy": l_spol,
        "next_log_vout": 1,
        "root_log_id": lid,
        "seq": 2,
        "terminal": False,
    }
    inc_b2 = {"batch_proof": bp2[bad_leaf], "checkpoint": cp2, "checkpoint_txid": tx2, "checkpoints_proof": sl.rfc9162_inclusion_proof(cl2, 1)}
    fraud5 = {
        "checkpoints_proof": sl.rfc9162_inclusion_proof(cl2, 0),
        "cp_a": cp1,
        "cp_a_txid": tx1,
        "cp_b": cp3,
        "cp_b_txid": tx3,
        "fraud_mode": "illegal_reversion",
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": "main",
        "rec_a": rec1,
        "rec_b": bad_rec,
        "rec_b_inclusion": inc_b2,
        "role": "notary",
        "smt_proof_a": sl.smt_prove(smt1_map, k_rec),
        "smt_proof_b": sl.smt_prove(smt_bad_map, k_rec),
        "type": "seallink-log-fraud/1",
    }
    h_d, err_d, _ = v._verify_state_record_inclusion_height(
        bad_rec, "seallink-log-reinstatement/1", inc_b2, lid, "notary", l_pin, cp3, sv.ChainView(ch5_bad), valid_log_ids={lid}, trusted_epoch_anchor=tea2
    )
    rf_bad = v.verify_log_fraud(fraud5, sv.ChainView(ch5_bad), journal=sv.FencedJournal(rm_h32("f41-j5-bad")), trusted_epoch_anchor=tea2)
    rf_ok = v.verify_log_fraud(fraud5, sv.ChainView(ch5_ok), journal=sv.FencedJournal(rm_h32("f41-j5-ok")), trusted_epoch_anchor=tea2)
    print(f"NEW-S4-05 direct inc_err={err_d}, verify_log_fraud collapsed={rf_bad.refusal_code}; neg ctrl valid tx2={rf_ok.verdict}")
    assert h_d is None and err_d == "CHAIN_TX_CONSTRUCTION", (h_d, err_d)
    assert rf_bad.verdict == "REFUSE" and rf_bad.refusal_code == "CHAIN_FRAME_INVALID", rf_bad
    assert rf_ok.verdict == "ADMIT", rf_ok

    # ==================== 5. H4-03(3): >65536B raw hex WIRE_MEMBER dead zone ====================
    raw_big_bytes = b"\xaa" * 65537
    raw_fit_bytes = b"\xaa" * 65536
    ch5_big = copy.deepcopy(ch5_ok)
    tx2_big = rm_h32("f41-s5-t2-big")
    ch5_big["txs"][tx1]["outputs"]["1"]["spent_by_txid"] = tx2_big
    ch5_big["txs"][tx2_big] = {
        "confirmed_height": 749300,
        "inputs": [sv.make_segwit_input(tx1, 1, witness_extra=[l_seal["comp"]])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(raw_big_bytes).hex()).hex(),
        "outputs": {},
    }
    rm.normalize_chain_fixture(ch5_big, materialize_opreturn=False)

    ch5_fit = copy.deepcopy(ch5_ok)
    tx2_fit = rm_h32("f41-s5-t2-fit")
    ch5_fit["txs"][tx1]["outputs"]["1"]["spent_by_txid"] = tx2_fit
    ch5_fit["txs"][tx2_fit] = {
        "confirmed_height": 749300,
        "inputs": [sv.make_segwit_input(tx1, 1, witness_extra=[l_seal["comp"]])],
        "opreturn_hex": sl.encode_opreturn(0x14, sl.sha256(raw_fit_bytes).hex()).hex(),
        "outputs": {},
    }
    rm.normalize_chain_fixture(ch5_fit, materialize_opreturn=False)

    f_raw_big = {
        "cp_next_raw_hex": raw_big_bytes.hex(),
        "cp_next_txid": tx2_big,
        "cp_prev": cp1,
        "cp_prev_txid": tx1,
        "fraud_mode": "invalid_checkpoint_chain",
        "genesis": GEN,
        "genesis_seal_outpoint": gen_op,
        "log_id": lid,
        "network": "main",
        "role": "notary",
        "type": "seallink-log-fraud/1",
    }
    f_raw_fit = {**f_raw_big, "cp_next_raw_hex": raw_fit_bytes.hex(), "cp_next_txid": tx2_fit}
    r_raw_big = v.verify_log_fraud(f_raw_big, sv.ChainView(ch5_big))
    r_raw_fit = v.verify_log_fraud(f_raw_fit, sv.ChainView(ch5_fit))
    print(f"H4-03(3) 65537B committed raw preimage: {r_raw_big.verdict} {r_raw_big.refusal_code}; neg ctrl 65536B committed: {r_raw_fit.verdict} {r_raw_fit.refusal_code}")
    assert r_raw_big.verdict == "REFUSE" and r_raw_big.refusal_code == "WIRE_MEMBER", r_raw_big
    assert r_raw_fit.verdict == "ADMIT" and r_raw_fit.details.get("closure_cause") == "LOG_COMPROMISED", r_raw_fit

    # ==================== 6. H4-09(1, 2): Multi-clause window intersection & optional_stop contradiction ====================
    cl_s0, cl_s1 = h32("f41-ms0"), h32("f41-ms1")
    cl_m0 = {"machine_terms": {"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work"}], "not_before_height": 749900, "not_after_height": 750200}}
    cl_m1 = {"machine_terms": {"capabilities": [{"action": "mail/send", "target": "mailbox:id/alice:work"}], "not_before_height": 750000, "not_after_height": 750500}}
    c_multi = {
        **c_mod,
        "clause_commitments": [sl.clause_commit(cl_s0, cl_m0), sl.clause_commit(cl_s1, cl_m1)],
        "machine_clause_indices": [0, 1],
        "window": {"not_before_height": 749900, "not_after_height": 750500},
    }
    disclosed_m = {"0": {"clause": cl_m0, "salt_hex": cl_s0}, "1": {"clause": cl_m1, "salt_hex": cl_s1}}
    err_mc_out, _ = v._verify_contract_disclosed_clauses(
        c_multi,
        disclosed_m,
        leaf_gp={"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work"}], "not_before_height": 749910, "not_after_height": 749990},
        executor_cfg={},
        require_runtime_config=False,
    )
    err_mc_in, _ = v._verify_contract_disclosed_clauses(
        c_multi,
        disclosed_m,
        leaf_gp={"capabilities": [{"action": "mail/read", "target": "mailbox:id/alice:work"}], "not_before_height": 750010, "not_after_height": 750190},
        executor_cfg={},
        require_runtime_config=False,
    )
    print(f"H4-09(1) multi-clause window intersection [749910,749990): {err_mc_out}; neg ctrl [750010,750190): {err_mc_in}")
    assert err_mc_out == "CONTRACT_TERMS_MISMATCH", err_mc_out
    assert err_mc_in is None, err_mc_in

    f_opt = rm._delegation_fx(notary_mode="optional_stop", with_stop=True)
    r_opt = v.admit_and_reserve(
        f_opt["invocation"], f_opt["bundle"], sv.ChainView(f_opt["chain"]), sv.FencedJournal(rm_h32("f41-j-opt")), f_opt["executor_cfg"]
    )
    f_req = rm._delegation_fx(notary_mode="required_act", with_stop=True)
    r_req = v.admit_and_reserve(
        f_req["invocation"], f_req["bundle"], sv.ChainView(f_req["chain"]), sv.FencedJournal(rm_h32("f41-j-req")), f_req["executor_cfg"]
    )
    print(f"H4-09(2) optional_stop w/o notary_act: {r_opt.verdict} {r_opt.refusal_code}; neg ctrl required_act: {r_req.verdict} {r_req.refusal_code}")
    assert r_opt.verdict == "ADMIT", r_opt
    assert r_req.verdict == "REFUSE" and r_req.refusal_code == "NOTARY_REQUIRED", r_req

    print("PASS: poc_41_surface4_contracts_logs_mediums")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
PoC 10 (MEDIUM M-01, M-02, M-03, M-04, M-05; LOW L-02, L-04):
  - M-01 (Residual M-01): Raw `bytes` `origin_bundle` (`guardian_records`/`guardian_assents`
    silently dropped -> false `contested_burned`, `_pick_origin_bundle_for_oid` returns None).
  - M-02 (D18-H03): `_is_0x0e_guardian_csv_branch` accepts BIP-68-invalid `version=1` and
    out-of-uint32 `sequence` (`(-1 << 32) | 144`, `(1 << 32) | 144`).
  - M-03 (`0x14` & Gatekeeper): `_verify_log_tracked_item` `prev_hint_env` downgrades
    stateful `LOG_COMPROMISED` to non-closing `CHAIN_FRAME_INVALID`; `FencedJournal` accepts
    unbagged mismatched `checkpoints_peaks[]` causing false `LOG_COMPROMISED` on honest cp;
    `verify_artifact_ticket` swallows `CHAIN_MISMATCH` into `TICKET_PROOF_INVALID`.
  - M-04 (Migration & Clock): `verify_migration` omits 72h (`259200`s) max window on
    `holder_assent` (10-year assent admitted!) & closing-bracket `rebracket_tip.now` bypass!
  - M-05 (`FencedJournal` Edge Cases): `append()` heals a broken/fenced journal when
    `external_witness is None`; `session-state` `extend` leaks stale open token after `close`;
    `replay_persisted_entries` `session_token_map` hijacks/reopens closed session;
    `append("settlement")` overwrites `GRANT_CLOSED` with `SINGLE_USE_CONSUMED`.
  - L-02 & L-04: Adult `person` without `guardian_policy` carrying `majority_commitment`
    permanently fails `GUARDIAN_TRANSFER_PENDING`; `verify_statement:10585` returns
    `WIRE_SIGNATURE` instead of `SERVICE_MIGRATION_INVALID`; `append("nonce")` ignores `scope`.

Target: SealLink v1.0.0-draft.18 @ 4522c4baa63ca309034258e32f49db1fb4e2ef15
Exit 0 iff all exploits + negative controls reproduce cleanly.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def attack_m01_and_m02_raw_bytes_origin_and_0x0e_csv() -> None:
    # --- M-01: Raw bytes in origin_bundle.guardian_records & _pick_origin_bundle_for_oid ---
    fx = rm._build_base_origin_fixture()
    ch = copy.deepcopy(fx["chain"])
    rm.normalize_chain_fixture(ch)
    v = sv.Tier1Verifier(trusted_origin_issuer_pins=fx["trusted_origin_issuer_pins"])

    # Control: dict guardian_records -> slot 1 is active
    st_dict, err_dict = v.verify_origin_and_status(fx["origin_bundle"], sv.ChainView(ch))
    assert err_dict is None and st_dict["slots"][1]["state"] == "active"

    # EXPLOIT: encode guardian_records as canonical JCS raw bytes -> silently dropped -> contested_burned!
    ob_bytes = copy.deepcopy(fx["origin_bundle"])
    ob_bytes["guardian_records"] = [sl.jcs_encode(g) for g in ob_bytes["guardian_records"]]
    st_b, err_b = v.verify_origin_and_status(ob_bytes, sv.ChainView(ch))
    assert err_b is None and st_b["slots"][1]["state"] == "contested_burned"

    # EXPLOIT: _pick_origin_bundle_for_oid returns None when origin is raw bytes!
    ob_orig_b = copy.deepcopy(fx["origin_bundle"])
    ob_orig_b["origin"] = sl.jcs_encode(ob_orig_b["origin"])
    picked_dict = v._pick_origin_bundle_for_oid(fx["_origin_id"], fx["origin_bundle"], None)
    picked_bytes = v._pick_origin_bundle_for_oid(fx["_origin_id"], ob_orig_b, None)
    assert picked_dict is not None and picked_bytes is None

    # --- M-02: _is_0x0e_guardian_csv_branch accepts version=1 & out-of-uint32 sequence ---
    disp_pk = rm._kp("m02-disp")["comp"]
    arb_pk = rm._kp("m02-arb")["comp"]
    guard_pk = rm._kp("m02-guard")["comp"]
    chal_pk = rm._kp("m02-chal")["comp"]
    pend_pol = {
        "kind": "branch",
        "template": "guardian_slot_pending",
        "delay_blocks": 144,
        "keys": {
            "arbiter": arb_pk,
            "challenger": chal_pk,
            "disposer": disp_pk,
            "guardian": guard_pk,
        },
    }
    pend_op = {"txid": _h32("m02-pend"), "vout": 0}
    inp_ok = sv.make_guardian_csv_input(pend_op["txid"], 0, pend_pol, sequence=144)
    inp_neg = sv.make_guardian_csv_input(pend_op["txid"], 0, pend_pol, sequence=(-1 << 32) | 144)
    inp_hi = sv.make_guardian_csv_input(pend_op["txid"], 0, pend_pol, sequence=(1 << 32) | 144)
    # Control: sequence with bit 31 set (disabled) is rejected
    inp_dis = sv.make_guardian_csv_input(pend_op["txid"], 0, pend_pol, sequence=(1 << 31) | 144)

    ok_v1 = sv.Tier1Verifier._is_0x0e_guardian_csv_branch({"version": 1, "inputs": [inp_ok]}, pend_op, pend_pol, 144)
    ok_neg = sv.Tier1Verifier._is_0x0e_guardian_csv_branch({"version": 2, "inputs": [inp_neg]}, pend_op, pend_pol, 144)
    ok_hi = sv.Tier1Verifier._is_0x0e_guardian_csv_branch({"version": 2, "inputs": [inp_hi]}, pend_op, pend_pol, 144)
    ok_dis = sv.Tier1Verifier._is_0x0e_guardian_csv_branch({"version": 2, "inputs": [inp_dis]}, pend_op, pend_pol, 144)

    print("[M-01 & M-02 - Raw bytes origin_bundle & 0x0e CSV BIP-68 version/uint32 Gaps]")
    print(f"  M-01 guardian_records: dict->{st_dict['slots'][1]['state']}, raw_bytes->{st_b['slots'][1]['state']}; _pick_origin_bundle_for_oid(bytes)->{picked_bytes}")
    print(f"  M-02 0x0e CSV: control(bit31)={ok_dis}, version=1->{ok_v1}, neg_seq->{ok_neg}, >u32_seq->{ok_hi}")

    assert ok_dis is False and ok_v1 is True and ok_neg is True and ok_hi is True


def attack_m03_0x14_prev_hint_peaks_bagging_and_gatekeeper() -> None:
    eco = bd11._build_log_ecosystem("d18-m03")
    cp1_env, cp1_tx = eco["cp1_env"], eco["cp1_tx"]
    iss_sk = eco["iss_role"]["sk"]
    seal_pol = eco["seal_pol"]
    seal_spk = rm._spk_hex(seal_pol)
    lid = eco["log_id"]

    v = sv.Tier1Verifier(enabled_modules=sv.Tier1Verifier._VALID_MODULES)
    ch1 = copy.deepcopy(eco["chain_at_cp1"]); rm.normalize_chain_fixture(ch1)

    # Tampered cp_2 (bad prev_checkpoint_id) on top of cp_1
    cp2_bad_p = copy.deepcopy(cp1_env["payload"])
    cp2_bad_p["seq"] = 2
    cp2_bad_p["prev_checkpoint_id"] = _h32("TAMPERED-PREV-ID")
    cp2_bad_p["prev_log_outpoint"] = {"txid": cp1_tx, "vout": 1}
    cp2_bad_p["batch_count"] = 0
    cp2_bad_p["batch_root"] = sl.EMPTY_BATCH_ROOT
    cp2_bad_p["checkpoints_root"] = sl.ckpt_leaf(1, eco["cp1_sid"]).hex()
    cp2_bad_env = sl.sign_envelope(cp2_bad_p, [iss_sk])
    cp2_bad_tx = _h32("m03-cp2-bad")
    f2 = sl.encode_opreturn(0x14, sl.content_addr(cp2_bad_env)).hex()
    ch2 = copy.deepcopy(eco["chain_at_cp1"])
    ch2["txs"][cp1_tx]["outputs"]["1"]["spent_by_txid"] = cp2_bad_tx
    ch2["txs"][cp2_bad_tx] = {
        "confirmed_height": ch1["tip_height"] + 1,
        "inputs": [rm.make_policy_input(cp1_tx, 1, seal_pol)],
        "opreturn_hex": f2,
        "outputs": {"0": {"script_pubkey_hex": f2}, "1": {"script_pubkey_hex": seal_spk, "value_sat": 1000}},
    }
    rm.sync_chain_tip(ch2, ch1["tip_height"] + 10)
    rm.normalize_chain_fixture(ch2)

    # Control: direct verify_log_checkpoint closes LOG_COMPROMISED!
    j_dir = sv.FencedJournal(_h32("m03-jdir"), chain_scope=("main", GENESIS_MAIN))
    assert v.verify_log_checkpoint(cp1_env, cp1_tx, sv.ChainView(ch1), journal=j_dir).verdict == "ADMIT"
    r_dir = v.verify_log_checkpoint(cp2_bad_env, cp2_bad_tx, sv.ChainView(ch2), journal=j_dir)

    # EXPLOIT 3A: via verify_notary_act (`_verify_log_tracked_item` passes prev_cp_env=cp_1) ->
    # hits L8090 BEFORE L8181 and downgrades LOG_COMPROMISED to non-closing CHAIN_FRAME_INVALID!
    j_item = sv.FencedJournal(_h32("m03-jitem"), chain_scope=("main", GENESIS_MAIN))
    assert v.verify_log_checkpoint(cp1_env, cp1_tx, sv.ChainView(ch1), journal=j_item).verdict == "ADMIT"
    ctx_bad = {
        "checkpoint": cp1_env, "checkpoint_txid": cp1_tx, "batch_proof": eco["b1_proof"],
        "head_checkpoint": cp2_bad_env, "head_checkpoint_txid": cp2_bad_tx,
        "checkpoints_proof": {"leaf_index": 0, "tree_size": 1, "hashes": []},
        "smt_proof": sl.smt_prove({}, eco["denial_key"]),
    }
    r_item = v.verify_notary_act(eco["item_env"], None, sv.ChainView(ch2), log_ctx=ctx_bad, journal=j_item)

    # EXPLOIT 3B: FencedJournal accepts mismatched checkpoints_peaks[] without bagging check -> false LOG_COMPROMISED on honest cp_3!
    j_pk = sv.FencedJournal(_h32("m03-jpk"), chain_scope=("main", GENESIS_MAIN))
    ch2_ok = copy.deepcopy(eco["chain_at_cp2"]); rm.normalize_chain_fixture(ch2_ok)
    assert v.verify_log_checkpoint(eco["cp2_env"], eco["cp2_tx"], sv.ChainView(ch2_ok), journal=j_pk).verdict == "ADMIT"
    # Inject valid-schema log-head with wrong peak hash at seq=2 (len == popcount(1) == 1, does NOT bag to checkpoints_root!)
    bad_lh = copy.deepcopy(j_pk.entries[-1]["body"])
    bad_lh["checkpoints_peaks"] = [_h32("CORRUPTED-PEAK-DOES-NOT-BAG")]
    j_pk_bad = sv.FencedJournal(_h32("m03-jpk2"), chain_scope=("main", GENESIS_MAIN))
    j_pk_bad.append("log-head", bad_lh)  # Passes schema & append with ZERO error!
    # Next HONEST cp_3 gets falsely closed LOG_COMPROMISED!
    cp2_p = eco["cp2_env"]["payload"]
    leaves_12 = [sl.ckpt_leaf(1, eco["cp1_sid"]), sl.ckpt_leaf(2, eco["cp2_sid"])]
    cp3_p = copy.deepcopy(cp2_p)
    cp3_p["seq"] = 3
    cp3_p["prev_checkpoint_id"] = eco["cp2_sid"]
    cp3_p["prev_log_outpoint"] = {"txid": eco["cp2_tx"], "vout": 1}
    cp3_p["batch_count"] = 0
    cp3_p["batch_root"] = sl.EMPTY_BATCH_ROOT
    cp3_p["checkpoints_root"] = sl.rfc9162_mth(leaves_12).hex()
    cp3_env = sl.sign_envelope(cp3_p, [iss_sk])
    cp3_tx = _h32("m03-honest-cp3")
    f3 = sl.encode_opreturn(0x14, sl.content_addr(cp3_env)).hex()
    ch3 = copy.deepcopy(eco["chain_at_cp2"])
    ch3["txs"][eco["cp2_tx"]]["outputs"]["1"]["spent_by_txid"] = cp3_tx
    ch3["txs"][cp3_tx] = {
        "confirmed_height": ch2_ok["tip_height"] + 1,
        "inputs": [rm.make_policy_input(eco["cp2_tx"], 1, seal_pol)],
        "opreturn_hex": f3,
        "outputs": {"0": {"script_pubkey_hex": f3}, "1": {"script_pubkey_hex": seal_spk, "value_sat": 1000}},
    }
    rm.sync_chain_tip(ch3, ch2_ok["tip_height"] + 10)
    rm.normalize_chain_fixture(ch3)
    r_false_close = v.verify_log_checkpoint(cp3_env, cp3_tx, sv.ChainView(ch3), journal=j_pk_bad)

    # EXPLOIT 3C: verify_artifact_ticket:9357 swallows CHAIN_MISMATCH from verify_release into TICKET_PROOF_INVALID!
    import json
    sec_vec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))
    gk_case = next(c for c in sec_vec["cases"] if c["id"] == "d11-artf-hardened-2of3-fsverity-and-release-floor-admit")
    tkt_cm = copy.deepcopy(gk_case["inputs"]["ticket"])
    rel_cm_p = copy.deepcopy(tkt_cm["release"]["payload"])
    rel_cm_p["genesis"] = _h32("m03c-wrong-genesis")
    tkt_cm["release"] = sl.sign_envelope(rel_cm_p, [rm._kp("m03c-rel")["sk"]])
    gk_ch = sv.ChainView(gk_case["inputs"]["chain"])
    r_rel_direct = v.verify_release(tkt_cm["release"], gk_ch)
    r_tkt_cm = v.verify_artifact_ticket(tkt_cm, gk_case["inputs"]["policy"], gk_ch)

    print("[M-03 - 0x14 prev_hint_env Downgrade, Unvalidated checkpoints_peaks[], & Refusal Code Swallowing]")
    print(f"  3A Direct verify_log_checkpoint(tampered cp2): {r_dir.verdict}/{r_dir.refusal_code}, closures={len(j_dir.closures)}")
    print(f"  3A Via verify_notary_act(prev_hint_env):       {r_item.verdict}/{r_item.refusal_code}, closures={len(j_item.closures)} (DOWNGRADED!)")
    print(f"  3B Unbagged checkpoints_peaks on honest cp3:   {r_false_close.verdict}/{r_false_close.refusal_code} (FALSE CLOSURE!)")
    print(f"  3C verify_release(wrong genesis) direct vs ticket: {r_rel_direct.refusal_code} -> {r_tkt_cm.refusal_code} (SWALLOWED!)")

    assert r_dir.refusal_code == "LOG_COMPROMISED" and len(j_dir.closures) == 1
    assert r_item.refusal_code == "CHAIN_FRAME_INVALID" and len(j_item.closures) == 0
    assert r_false_close.refusal_code == "LOG_COMPROMISED"
    assert r_rel_direct.refusal_code == "CHAIN_MISMATCH" and r_tkt_cm.refusal_code == "TICKET_PROOF_INVALID"


def attack_m04_and_m05_and_l02_l04_clock_journal_and_misc() -> None:
    v = sv.Tier1Verifier(enabled_modules=sv.Tier1Verifier._VALID_MODULES)

    # --- M-04A & M-04B: Closing-bracket rebracket_tip.now bypass & 10-year migration holder_assent ---
    fx = rm._base_invocation_fixture()
    now0 = 1795220000
    src_rk, dst_rk = fx["_keys"]["host_rcpt"], rm._kp("m04b-dst-rk")
    dst_own = rm._kp("m04b-dst-own")
    dst_pol = {"kind": "key", "pk": dst_own["comp"]}
    dst_reg = {"txid": _h32("m04b-dst-reg"), "vout": 0}
    src_pin = {"name": "id/mail-host-a", "owner_policy": fx["_host_owner_pol"], "registration": fx["_host_reg"]}
    dst_pin = {"name": "id/m04b-dst", "owner_policy": dst_pol, "registration": dst_reg}
    h_pin = {"name": "id/alice", "owner_policy": fx["_alice_owner_pol"], "registration": fx["_alice_reg"]}
    dst_man = {"network": "main", "owner": "id/m04b-dst", "seq": 1, "service": {"actions": ["mail/read"], "endpoint": "https://dst18.example.org/sl", "receipt_key": dst_rk["xonly"], "service_type": "mail", "tls_spki_sha256": _h32("m04b-tls")}, "type": "seallink-manifest/1"}
    al_man_m = {"network": "main", "owner": "id/alice", "providers": [{"label": "inbox", "provider": dst_pin, "service_type": "mail"}], "seq": 2, "type": "seallink-manifest/1"}
    mid_m = _h32("m04b-mig-1")
    jc_m = _h32("m04b-mig-jc")
    inv_m = {"holder_name": "id/alice", "items": [{"media_type": "message/rfc822", "path": "mail/m1.eml", "sha256": _h32("m04b-m1"), "size_bytes": "64"}], "label": "inbox", "migration_id": mid_m, "service_type": "mail"}
    inv_m_sha = sl.sha256(sl.jcs_encode(inv_m)).hex()
    mp_m = {"dest_executor": dst_pin, "genesis": GENESIS_MAIN, "holder": h_pin, "inventory_sha256": inv_m_sha, "issued_at": now0 - 10, "journal_commitment": jc_m, "journal_pos": 5, "label": "inbox", "migration_id": mid_m, "network": "main", "outstanding_exposure": [], "service_type": "mail", "source_executor": src_pin, "type": "seallink-migration/1"}
    menv_m = sl.sign_envelope(mp_m, [src_rk["sk"]])
    f_stmt_m = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": src_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-fence", "subject": {"dest_executor": dst_pin, "holder": h_pin, "inventory_sha256": inv_m_sha, "migration_id": mid_m, "predecessor_grant_seals": [], "source_journal_commitment": jc_m, "source_journal_pos": 5}, "type": "seallink-statement/1"}, [src_rk["sk"]])
    ha_10y = sl.sign_envelope({"expires_at": now0 - 10 + 315_360_000, "genesis": GENESIS_MAIN, "issued_at": now0 - 10, "network": "main", "nonce": _h32("m04b-ha10y"), "party_id": "h", "party_name": "id/alice", "party_role": "holder", "target_id": sl.object_id(mp_m), "target_type": "seallink-migration/1", "type": "seallink-assent/1"}, [fx["_keys"]["alice_gr"]["sk"]])
    acc_m = sl.sign_envelope({"genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 1, "statement_kind": "migration-accept", "subject": {"holder": h_pin, "inventory_sha256": inv_m_sha, "migration_id": mid_m, "source_executor": src_pin}, "type": "seallink-statement/1"}, [dst_rk["sk"]])
    ch_mig = copy.deepcopy(fx["chain"])
    ch_mig["now"] = now0
    ch_mig["credible_utc_interval"] = [now0 - 50, now0 + 150]
    ch_mig["names"]["id/m04b-dst"] = sv.make_name_history("id/m04b-dst", dst_reg, dst_pol, {"m": {"h": sl.content_addr(dst_man), "s": 1}}, first_height=748000, update_height=749000)
    ch_mig["names"]["id/alice"] = sv.make_name_history("id/alice", fx["_alice_reg"], fx["_alice_owner_pol"], {"link": {"grant": fx["_keys"]["alice_gr"]["xonly"]}, "m": {"h": sl.content_addr(al_man_m), "s": 2}}, first_height=748000, update_height=749000)
    rm.normalize_chain_fixture(ch_mig)
    mans_m = {sl.content_addr(fx["_host_man"]): fx["_host_man"], sl.content_addr(dst_man): dst_man, sl.content_addr(al_man_m): al_man_m}
    eb_m = {"fencing_statement": f_stmt_m, "inventory": inv_m, "source_journal_commitment": jc_m, "source_journal_pos": 5}
    j_mig = sv.FencedJournal(_h32("m04b-jmig"), chain_scope=("main", GENESIS_MAIN))
    r_mig_10y = v.verify_migration(
        menv_m, eb_m, j_mig, sv.ChainView(ch_mig), mans_m,
        local_executor_pin=dst_pin, holder_assent=ha_10y, dest_accept_stmt=acc_m, mode="activate",
    )

    # M-04A: Statement expired at now0+50 (BEFORE closing bracket rebracket_tip.now=now0+100!)
    ch_rb = copy.deepcopy(ch_mig)
    ch_rb["rebracket_tip"] = {
        "first_sight": now0 + 50, "hash": ch_rb["tip_hash"], "header_time": now0 + 50,
        "height": ch_rb["tip_height"], "now": now0 + 100,
    }
    rm.normalize_chain_fixture(ch_rb)
    stmt_exp = sl.sign_envelope({
        "genesis": GENESIS_MAIN, "issuer": dst_pin, "network": "main",
        "not_after": now0 + 50, "not_before": now0 - 10, "seq": 2,
        "statement_kind": "migration-accept",
        "subject": {"holder": h_pin, "inventory_sha256": inv_m_sha, "migration_id": mid_m, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }, [dst_rk["sk"]])
    r_stmt_rb = v.verify_statement(stmt_exp, sv.ChainView(ch_rb), owner_manifest=dst_man)

    # --- M-05A: FencedJournal.append() without external_witness heals a broken/fenced journal! ---
    j_heal = sv.FencedJournal(_h32("m05-jheal"), chain_scope=("main", GENESIS_MAIN))
    j_heal.write_token_active = False
    j_heal.witness_readable = False
    j_heal.witness_pos = 999
    assert j_heal.check_continuity() == "JOURNAL_LOST"
    j_heal.append("nonce", {"expires_at": 1795223600, "invocation_id": _h32("m05-inv-h"), "nonce": _h32("n1"), "scope": "auth"})
    healed_pos = j_heal.witness_pos  # Overwritten to 1!

    # --- M-05B: session-state op=="extend" with new token_sha256 leaks stale open token after close! ---
    j_ext = sv.FencedJournal(_h32("m05-jext"), chain_scope=("main", GENESIS_MAIN))
    sid = _h32("m05-sid")
    t1, t2 = _h32("m05-t1"), _h32("m05-t2")
    j_ext.append("session-state", {"expires_at": 1795223600, "grant_id": _h32("g1"), "op": "open", "recorded_at": 1795220000, "session_id": sid, "slot_binding": _h32("sb"), "token_sha256": t1})
    j_ext.append("session-state", {"expires_at": 1795227200, "grant_id": _h32("g1"), "op": "extend", "recorded_at": 1795220100, "session_id": sid, "slot_binding": _h32("sb"), "token_sha256": t2})
    j_ext.append("session-state", {"expires_at": 1795227200, "grant_id": _h32("g1"), "op": "close", "recorded_at": 1795220200, "session_id": sid, "slot_binding": _h32("sb")})
    t1_closed = j_ext.sessions[t1]["closed"]
    t2_closed = j_ext.sessions[t2]["closed"]

    # --- M-05C: replay_persisted_entries session_token_map overwrites & reopens a closed session! ---
    ew_s: dict = {}
    j_src = sv.FencedJournal(_h32("m05-jsrc"), external_witness=ew_s, chain_scope=("main", GENESIS_MAIN))
    sid_v, sid_a = _h32("m05-sid-v"), _h32("m05-sid-a")
    tv = _h32("m05-tv")
    j_src.append("session-state", {"expires_at": 1795223600, "grant_id": _h32("g1"), "op": "open", "recorded_at": 1795220000, "session_id": sid_v, "slot_binding": _h32("sbv"), "token_sha256": tv})
    j_src.append("session-state", {"expires_at": 1795223600, "grant_id": _h32("g1"), "op": "close", "recorded_at": 1795220100, "session_id": sid_v, "slot_binding": _h32("sbv")})
    j_src.append("session-state", {"expires_at": 1795229999, "grant_id": _h32("g2"), "op": "extend", "recorded_at": 1795220200, "session_id": sid_a, "slot_binding": _h32("sba")})
    j_rep = sv.FencedJournal.replay_persisted_entries(
        j_src.journal_id, j_src.entries, external_witness=copy.deepcopy(ew_s), session_token_map={sid_a: tv}
    )
    hijacked_closed = j_rep.sessions[tv]["closed"]
    hijacked_cont = j_rep.check_continuity()

    # --- M-05D: append("settlement") overwrites prior GRANT_CLOSED cause with SINGLE_USE_CONSUMED! ---
    j_set = sv.FencedJournal(_h32("m05-jset"), chain_scope=("main", GENESIS_MAIN))
    cgid = _h32("m05-cgid")
    j_set.record_closure({"subject_id": cgid, "subject_kind": "grant"}, "GRANT_CLOSED", observed_at=1795220000)
    assert j_set.closures[f"grant:{cgid}"]["cause"] == "GRANT_CLOSED"
    j_set.append("settlement", {
        "closes_grant_id": cgid, "grant_id": cgid, "invocation_id": _h32("m05-inv"), "outcome": "executed",
        "receipt_sha256": _h32("m05-rcpt"), "recorded_at": 1795220010, "settlements": [],
        "single_use_consumed": True, "use_txid": _h32("m05-utx"),
    })
    overwritten_cause = j_set.closures[f"grant:{cgid}"]["cause"]

    # --- L-02: Adult person WITHOUT guardian_policy carrying majority_commitment fails GUARDIAN_TRANSFER_PENDING ---
    fx_o = rm._build_base_origin_fixture()
    ob_l02 = copy.deepcopy(fx_o["origin_bundle"])
    op_l02 = ob_l02["origin"]["payload"]
    op_l02.pop("guardian_policy", None)  # Adult person (no guardian_policy), keeps claims.majority_commitment!
    ob_l02.pop("guardian_records", None)
    ob_l02.pop("guardian_assents", None)
    ob_l02["origin"] = sl.sign_envelope(op_l02, [fx_o["_keys"]["reg_cred"]["sk"]])
    new_oid = sl.object_id(op_l02)
    b1_l02 = ob_l02["name_binding"]
    b1_l02["origin_id"] = new_oid
    ch_l02 = copy.deepcopy(fx_o["chain"])
    for txid_k, tx_v in ch_l02["txs"].items():
        if isinstance(tx_v.get("opreturn_hex"), str) and tx_v["opreturn_hex"].startswith("6a") and "534c4e4b09" in tx_v["opreturn_hex"]:
            tx_v["opreturn_hex"] = sl.encode_opreturn(0x09, sl.content_addr(ob_l02["origin"])).hex()
            tx_v.pop("outputs", None)
        elif isinstance(tx_v.get("opreturn_hex"), str) and tx_v["opreturn_hex"].startswith("6a") and "534c4e4b0c" in tx_v["opreturn_hex"]:
            tx_v["opreturn_hex"] = sl.encode_opreturn(0x0c, sl.content_addr(b1_l02)).hex()
            tx_v.pop("outputs", None)
    wname = b1_l02["name"]
    b1_spk = bytes.fromhex(rm._spk_hex(b1_l02["owner_policy"]))
    for u_i in ch_l02["names"][wname]["updates"]:
        val_u = sl.jcs_encode({"link": {"grant": fx_o["_keys"]["ward_gr"]["xonly"], "origin": new_oid}})
        if u_i["op"] == "NAME_FIRSTUPDATE":
            u_i["output_script_hex"] = sl.encode_name_output("NAME_FIRSTUPDATE", b1_spk, name=wname.encode(), rand=b"\x11" * 20, value=val_u).hex()
        else:
            u_i["output_script_hex"] = sl.encode_name_output("NAME_UPDATE", b1_spk, name=wname.encode(), value=val_u).hex()
    ch_l02["now"] = fx_o["_maj_unix"] + 100
    ch_l02["credible_utc_interval"] = [fx_o["_maj_unix"] + 50, fx_o["_maj_unix"] + 200]
    rm.normalize_chain_fixture(ch_l02)
    v_l02 = sv.Tier1Verifier(trusted_origin_issuer_pins=fx_o["trusted_origin_issuer_pins"])
    st_l02, err_l02 = v_l02.verify_origin_and_status(ob_l02, sv.ChainView(ch_l02))

    # --- L-04A: FencedJournal.append("nonce") flat namespace ignores scope ---
    j_nc = sv.FencedJournal(_h32("l04-jnc"), chain_scope=("main", GENESIS_MAIN))
    same_n = _h32("l04-shared-nonce")
    j_nc.append("nonce", {"expires_at": 1795223600, "invocation_id": _h32("inv-1"), "nonce": same_n, "scope": "auth"})
    j_nc.append("nonce", {"expires_at": 1795223601, "invocation_id": _h32("inv-2"), "nonce": same_n, "scope": "owner-command"})
    flat_collision = (same_n in j_nc.nonces and j_nc.nonces[same_n] == _h32("inv-2"))

    # --- L-04B: verify_statement(migration-accept) returns WIRE_SIGNATURE when service.receipt_key is absent ---
    stmt_mig_acc = sl.sign_envelope({
        "genesis": GENESIS_MAIN,
        "issuer": h_pin, "network": "main", "not_after": now0 + 600, "not_before": now0 - 10, "seq": 2,
        "statement_kind": "migration-accept",
        "subject": {"holder": h_pin, "inventory_sha256": inv_m_sha, "migration_id": mid_m, "source_executor": src_pin},
        "type": "seallink-statement/1",
    }, [fx["_keys"]["alice_gr"]["sk"]])
    # Alice's manifest has NO service.receipt_key -> returns WIRE_SIGNATURE instead of SERVICE_MIGRATION_INVALID!
    r_stmt_mig = v.verify_statement(stmt_mig_acc, sv.ChainView(ch_mig), owner_manifest=al_man_m)

    print("[M-04, M-05, L-02, L-04 - Clock, FencedJournal Edge Cases, Adult majority_commitment, & Misc]")
    print(f"  M-04A Closing-bracket rebracket_tip.now bypass (verify_statement): {r_stmt_rb.verdict}")
    print(f"  M-04B verify_migration 10-year holder_assent (spec max 72h):       {r_mig_10y.verdict}")
    print(f"  M-05A append() w/o external_witness heals broken journal:          witness_pos 999 -> {healed_pos}")
    print(f"  M-05B extend w/ new token_sha256 after close:                      t1_closed={t1_closed}, t2_closed={t2_closed}")
    print(f"  M-05C replay session_token_map reopens closed victim token:        victim_closed={hijacked_closed}, continuity={hijacked_cont}")
    print(f"  M-05D append('settlement') overwrites GRANT_CLOSED:                cause={overwritten_cause}")
    print(f"  L-02  Adult person w/o guardian_policy + majority_commitment:      st={st_l02}, err={err_l02}")
    print(f"  L-04A append('nonce') ignores scope (flat collision):              {flat_collision}")
    print(f"  L-04B verify_statement(migration-accept) missing receipt_key:      {r_stmt_mig.verdict}/{r_stmt_mig.refusal_code}")

    assert r_stmt_rb.verdict == "ADMIT"
    assert r_mig_10y.verdict == "ADMIT"
    assert healed_pos == 1
    assert t1_closed is False and t2_closed is True
    assert hijacked_closed is False and hijacked_cont is None
    assert overwritten_cause == "SINGLE_USE_CONSUMED"
    assert st_l02 is None and err_l02 == "GUARDIAN_TRANSFER_PENDING"
    assert flat_collision is True
    assert r_stmt_mig.verdict == "REFUSE" and r_stmt_mig.refusal_code == "WIRE_SIGNATURE"


if __name__ == "__main__":
    attack_m01_and_m02_raw_bytes_origin_and_0x0e_csv()
    attack_m03_0x14_prev_hint_peaks_bagging_and_gatekeeper()
    attack_m04_and_m05_and_l02_l04_clock_journal_and_misc()
    print("POC_10_REPRODUCED_OK")

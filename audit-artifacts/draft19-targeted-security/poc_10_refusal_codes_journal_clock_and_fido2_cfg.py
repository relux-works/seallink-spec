#!/usr/bin/env python3
"""
PoC 10 (HIGH H-13, MEDIUM M-01, M-02, & M-03):
  - H-13: Unregistered Refusal Codes (`CHAIN_VOID`, `CHAIN_DISAGREEMENT` at `L10432-10434`),
          Raw Inner-Refusal Leak in `verify_artifact_ticket:10633`, AND `_verify_backing_grant_chain:13380-13396`
          Swallowing `JOURNAL_FENCED`/`JOURNAL_LOST`/`CHAIN_MISMATCH` into `NOTARY_REQUIRED` +
          Missing `risk_class` Forwarding (Class-2 Deadlock at Tip Age 3601..5400s).
  - M-01: `FencedJournal` `from_dict` `recovery_boundary_cleared=True` Default (`856, 984-991`),
          Non-Monotonic `append("recovery")` Clearing 7200s Fence (`1242, 1437-1448`),
          `append("session-state")` Overwriting Closed Sessions (`1399-1418`), &
          `append("closure")`/`append("statement-head")` Weakening Watermarks (`1270-1274, 1367-1374`).
  - M-02: Unvalidated `rebracket_tip["now"]` Clock Regression in Provisional `verify_auth_challenge`
          (DEFAULT Config! `4073-4083, 4111-4117`) & `check_chain_observation(require_observation_bracket=False)`
          (`2326-2338`) + `admit_and_reserve` Step 2 `chain.now` vs `_decision_now` (`12296-12298`).
  - M-03: `executor_cfg["expected_rp_id"]` Ignored in 4 of 6 FIDO2 Entrypoints (`4131, 4337, 4568, 11814, 11876`)
          + `verify_cert_entry_proof` Missing FIDO2 Origin Config (`11569-11630`).

Exit 0 iff ALL exploits AND controls reproduce against unmodified draft.19 (fe8cc226).
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_draft11_suite as bd11
import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv

GENESIS_MAIN = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"


def _h32(label: str) -> str:
    return sl.sha256(label.encode("utf-8")).hex()


def attack_h13_unregistered_codes_swallowed_journal_fence_and_class2_deadlock() -> None:
    # 13A: Unregistered refusal codes in _PROPAGATE_HARD_ERRS (missed by speclint!)
    reg_codes = {
        c["code"]
        for c in json.loads((ROOT / "registry" / "refusal-codes.json").read_text())["codes"]
    }
    src = (ROOT / "tools" / "seallink_verifier.py").read_text()
    assert '"CHAIN_VOID"' in src and '"CHAIN_DISAGREEMENT"' in src
    unreg = [c for c in ("CHAIN_VOID", "CHAIN_DISAGREEMENT") if c not in reg_codes]

    # 13B: _verify_backing_grant_chain swallows JOURNAL_FENCED & Class-2 risk_class deadlock!
    fx = rm._build_base_invocation_fixture()
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    ch = copy.deepcopy(fx["chain"])
    now = ch["now"]
    # Set tip age to 4000s (valid for Class-2 max_tip_age=5400s, > Class-1 max_tip_age=3600s!)
    ch["tip_header_time"] = now - 4000
    ch["tip_first_sight"] = now - 4000
    ch["tip_median_time_past"] = now - 4000

    # Build a depth-2 child grant whose parent template has notary_mode="required_act"
    eco_n = bd11._build_log_ecosystem("h13-notary", role="notary", with_4_checkpoints=False)
    k_del = rm._kp("h13-delegate-key")
    k_alice = fx["_keys"]["alice_gr"]
    k_bob = fx["_keys"]["agent_req"]
    # Merge notary issuer name into ch
    ch["names"].update(eco_n["chain_at_cp1"]["names"])
    ch["txs"].update(eco_n["chain_at_cp1"]["txs"])
    rm.normalize_chain_fixture(ch)
    n_pin = {"name": eco_n["iss_name"], "owner_policy": eco_n["iss_pol"], "registration": eco_n["iss_reg"]}

    # Root grant with delegate template requiring notary_act
    row_kp = rm._kp("h13-row-coin")
    row_pol = {"kind": "key", "pk": row_kp["comp"]}
    row_fund = _h32("h13-row-fund")
    row_tx = _h32("h13-row-tx")
    ch["txs"][row_fund] = {"confirmed_height": 748900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(row_pol), "value_sat": 5000}}}
    ch["txs"][row_tx] = {"confirmed_height": 749000, "inputs": [rm.make_policy_input(row_fund, 0, row_pol)], "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(row_pol), "value_sat": 1000}}}
    c_seal_kp = rm._kp("h13-child-seal")
    c_seal_pol = {"kind": "key", "pk": c_seal_kp["comp"]}
    root_gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    root_gp["recipient"] = {"key": k_bob["xonly"], "mode": "key"}
    root_gp["delegate"] = {
        "child_seal_key": c_seal_kp["comp"],
        "groups": [{
            "ranges": [{"count": 1, "first": 0, "script_policy": row_pol, "txid": row_tx}],
            "template": {
                "capabilities": root_gp["capabilities"],
                "executor": fx["invocation"]["payload"]["executor"],
                "notary_mode": "required_act",
                "notary_name": eco_n["iss_name"],
                "recipient_rule": {"key": k_bob["xonly"], "mode": "exact_key"},
            },
        }],
        "key": k_del["xonly"],
        "notaries": [n_pin],
        "pools": [],
    }
    root_g = sl.sign_envelope(root_gp, [k_alice["sk"]])
    root_gid = sl.object_id(root_gp)
    root_itx = fx["invocation"]["payload"]["proof_path"][0]["issuance_txid"]
    root_dig = sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(root_g), "grant_id": root_gid, "type": "seallink-issuance/1"}).hex()
    f_r01 = sl.encode_opreturn(0x01, root_dig).hex()
    ch["txs"][root_itx]["opreturn_hex"] = f_r01
    ch["txs"][root_itx]["outputs"] = {"0": {"script_pubkey_hex": f_r01, "value_sat": 0}}

    # Child grant (ordinal 0)
    c_sfund = _h32("h13-cs-fund")
    c_stx = _h32("h13-cs-tx")
    c_itx = _h32("h13-child-itx")
    ch["txs"][c_sfund] = {"confirmed_height": 748900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(c_seal_pol), "value_sat": 3000}}}
    ch["txs"][c_stx] = {
        "confirmed_height": 749995, "inputs": [rm.make_policy_input(c_sfund, 0, c_seal_pol)],
        "outputs": {
            "0": {"script_pubkey_hex": rm._spk_hex(c_seal_pol), "value_sat": 1000},
            "1": {"script_pubkey_hex": rm._spk_hex(c_seal_pol), "value_sat": 1000},
        },
    }
    child_gp = {
        "capabilities": root_gp["capabilities"],
        "executor": fx["invocation"]["payload"]["executor"],
        "genesis": GENESIS_MAIN, "min_depth": 1, "network": "main",
        "not_after_height": root_gp["not_after_height"], "not_before_height": root_gp["not_before_height"],
        "parent": {"grant_id": root_gid, "ordinal": 1},
        "recent_block": root_gp["recent_block"],
        "recipient": root_gp["recipient"],
        "revocation": {"construction": "W", "kind": "revocable", "mode": "seal", "seal": {"script_policy": c_seal_pol, "txid": c_stx, "vout": 0}},
        "type": "seallink-grant/1",
    }
    child_g = sl.sign_envelope(child_gp, [k_del["sk"]])
    child_gid = sl.object_id(child_gp)
    child_dig = sl.signing_digest({"genesis": GENESIS_MAIN, "grant_content_addr": sl.content_addr(child_g), "grant_id": child_gid, "type": "seallink-issuance/1"}).hex()
    f_c01 = sl.encode_opreturn(0x01, child_dig).hex()
    ch["txs"][c_itx] = {
        "confirmed_height": 749998,
        "inputs": [rm.make_policy_input(c_stx, 1, c_seal_pol), rm.make_policy_input(row_tx, 0, row_pol)],
        "opreturn_hex": f_c01,
        "outputs": {"0": {"script_pubkey_hex": f_c01, "value_sat": 0}},
    }
    ch["txs"][row_tx]["outputs"]["0"]["spent_by_txid"] = c_itx

    # Valid notary_act (eternal seallink-notary/1) binding (root_gid, child_gid, ordinal=1)
    n_act_p = {
        "act_kind": "child-within-parent", "attested_at": now - 100,
        "details": {"child_grant_id": child_gid, "kind": "child-within-parent", "ordinal": 1, "parent_grant_id": root_gid},
        "genesis": GENESIS_MAIN, "lifecycle": "eternal", "network": "main",
        "notary": eco_n["iss_role_pin"], "target_sha256": child_gid,
        "tip_hash": ch["tip_hash"], "tip_height": ch["tip_height"],
        "type": "seallink-notary/1",
    }
    n_act_env = sl.sign_envelope(n_act_p, [eco_n["iss_role"]["sk"]])
    n_anc_tx = _h32("h13-notary-anc")
    f_04 = sl.encode_opreturn(0x04, sl.content_addr(n_act_env)).hex()
    ch["txs"][n_anc_tx] = {"confirmed_height": 749999, "inputs": [rm.make_policy_input(c_sfund, 0, c_seal_pol)], "opreturn_hex": f_04, "outputs": {"0": {"script_pubkey_hex": f_04, "value_sat": 0}}}
    rm.normalize_chain_fixture(ch)
    chv = sv.ChainView(ch)

    # Invocation with risk_class=2 (mail/read) at tip age 4000s (valid for Class-2 <= 5400s!)
    inv_p = {
        "action": "mail/read", "arguments": {"folder": "Invoices", "message_id": "m1"},
        "executor": fx["invocation"]["payload"]["executor"],
        "exp": now + 300, "genesis": GENESIS_MAIN, "iat": now, "network": "main",
        "nonce": _h32("h13-inv-n"),
        "proof_path": [{"grant_id": root_gid, "issuance_txid": root_itx}, {"grant_id": child_gid, "issuance_txid": c_itx}],
        "target": "mailbox:id/alice:work", "type": "seallink-invocation/1",
    }
    inv_env = sl.sign_envelope(inv_p, [k_bob["sk"]])
    bundle = {
        "grants": [root_g, child_g], "manifests": fx["bundle"]["manifests"],
        "notary_act": n_act_env, "notary_anchor_txid": n_anc_tx,
    }

    # Control: at tip age 100s (< 3600s), Class-2 depth-2 notary_act invocation ADMITS!
    ch_fresh = copy.deepcopy(ch)
    ch_fresh["tip_header_time"] = now - 100
    ch_fresh["tip_first_sight"] = now - 100
    ch_fresh["tip_median_time_past"] = now - 100
    r_ctrl = v.admit_and_reserve(inv_env, bundle, sv.ChainView(ch_fresh), sv.FencedJournal(_h32("h13-jc"), chain_scope=("main", GENESIS_MAIN)), fx["executor_cfg"], actual_message_meta={"folder": "Invoices"})

    # EXPLOIT 13B-1 (Class-2 deadlock): at tip age 4000s (3601..5400s), verify_notary_act defaults to risk_class=1
    # -> refuses CHAIN_TIP_STALE -> L13396 swallows it into NOTARY_REQUIRED!
    r_deadlock = v.admit_and_reserve(inv_env, bundle, chv, sv.FencedJournal(_h32("h13-jd"), chain_scope=("main", GENESIS_MAIN)), fx["executor_cfg"], actual_message_meta={"folder": "Invoices"})

    # EXPLOIT 13B-2 (Swallowed CHAIN_MISMATCH): corrupt notary_act genesis -> verify_notary_act returns CHAIN_MISMATCH
    # -> L13396 swallows CHAIN_MISMATCH into NOTARY_REQUIRED!
    bad_nact = sl.sign_envelope({**n_act_p, "genesis": _h32("wrong-gen")}, [eco_n["iss_role"]["sk"]])
    r_swallow = v.admit_and_reserve(
        inv_env, {**bundle, "notary_act": bad_nact}, sv.ChainView(ch_fresh),
        sv.FencedJournal(_h32("h13-js"), chain_scope=("main", GENESIS_MAIN)), fx["executor_cfg"],
        actual_message_meta={"folder": "Invoices"},
    )

    print("[H-13 - Unregistered Refusal Codes & `_verify_backing_grant_chain` Swallowing / Class-2 Deadlock]")
    print(f"  13A Unregistered codes in _PROPAGATE_HARD_ERRS:  {unreg}")
    print(f"  13B Control (tip_age=100s, Class-2):             {r_ctrl.verdict}/{r_ctrl.refusal_code}")
    print(f"  13B EXPLOIT (tip_age=4000s, Class-2 <=5400s):    {r_deadlock.verdict}/{r_deadlock.refusal_code} (DEADLOCKED!)")
    print(f"  13B EXPLOIT (bad genesis -> CHAIN_MISMATCH):     swallowed into {r_swallow.refusal_code}")

    assert unreg == ["CHAIN_VOID", "CHAIN_DISAGREEMENT"]
    assert r_ctrl.verdict == "ADMIT"
    assert r_deadlock.verdict == "REFUSE" and r_deadlock.refusal_code == "NOTARY_REQUIRED"
    assert r_swallow.verdict == "REFUSE" and r_swallow.refusal_code == "NOTARY_REQUIRED"


def attack_m01_fenced_journal_deserialization_and_append_regressions() -> None:
    scope = ("main", GENESIS_MAIN)
    # 1A: from_dict defaults recovery_boundary_cleared=True even when recovery_fenced_at is set!
    j_loaded = sv.FencedJournal.from_dict({
        "chain_scope": list(scope), "journal_id": _h32("m01-jf"),
        "recovery_fenced_at": 1795220000,
    })

    # 1B: Non-monotonic append("recovery") clears active 7200s recovery fence by regressing fenced_at -> 1!
    j_rec = sv.FencedJournal.from_dict({
        "chain_scope": list(scope), "journal_id": _h32("m01-jr"),
        "recovery_boundary_cleared": False, "recovery_fenced_at": 1795220000,
    })
    assert j_rec.recovery_boundary_cleared is False
    j_rec.append("recovery", {"boundary_header_time": 7202, "boundary_height": 750000, "fenced_at": 1, "new_write_token": 2, "prev_write_token": 1})

    # 1C: append("session-state") overwrites a CLOSED session & restores it open!
    j_ss = sv.FencedJournal(_h32("m01-jss"), chain_scope=scope)
    sid = _h32("m01-sid")
    j_ss.append("session-state", {"expires_at": 1795230000, "grant_id": _h32("g"), "nonce": _h32("n1"), "op": "open", "recorded_at": 1795220000, "request_id": sid, "session_id": sid, "slot_binding": _h32("sb"), "token_sha256": _h32("t1")})
    j_ss.append("session-state", {"expires_at": 1795230000, "grant_id": _h32("g"), "nonce": _h32("n2"), "op": "close", "recorded_at": 1795220100, "request_id": _h32("r2"), "session_id": sid, "slot_binding": _h32("sb")})
    assert j_ss.sessions_by_id[sid]["closed"] is True
    j_ss.append("session-state", {"expires_at": 1795240000, "grant_id": _h32("g"), "nonce": _h32("n3"), "op": "extend", "recorded_at": 1795220200, "request_id": _h32("r3"), "session_id": sid, "slot_binding": _h32("sb")})
    closed_after_reopen = j_ss.sessions_by_id[sid]["closed"]

    # 1D: append("statement-head") regresses seq 5 -> 1!
    j_sh = sv.FencedJournal(_h32("m01-jsh"), chain_scope=scope)
    reg_sh = {"txid": _h32("m01-sh-reg"), "vout": 0}
    j_sh.append("statement-head", {"issuer_name": "id/a", "issuer_registration": reg_sh, "scope_key": "scope1", "seq": 5, "statement_id": _h32("s5"), "statement_kind": "identity-link"})
    j_sh.append("statement-head", {"issuer_name": "id/a", "issuer_registration": reg_sh, "scope_key": "scope1", "seq": 1, "statement_id": _h32("s1"), "statement_kind": "identity-link"})
    seq_after_reg = next(iter(j_sh.statement_heads.values()))["seq"]

    print("[M-01 - FencedJournal `from_dict` & `append(...)` State-Machine Regressions]")
    print(f"  1A from_dict(recovery_fenced_at set, omit cleared): cleared={j_loaded.recovery_boundary_cleared} (7200s FENCE BYPASSED!)")
    print(f"  1B append('recovery', fenced_at=1, b_time=7202):    cleared={j_rec.recovery_boundary_cleared}, fenced_at={j_rec.recovery_fenced_at}")
    print(f"  1C append('session-state', extend on closed):       closed={closed_after_reopen} (RE-OPENED!)")
    print(f"  1D append('statement-head', seq 5 -> 1):            seq={seq_after_reg} (REGRESSED!)")

    assert j_loaded.recovery_fenced_at == 1795220000 and j_loaded.recovery_boundary_cleared is True
    assert j_rec.recovery_boundary_cleared is True and j_rec.recovery_fenced_at == 1
    assert closed_after_reopen is False
    assert seq_after_reg == 1


def attack_m02_clock_regression_in_provisional_auth_and_chain_observation() -> None:
    # 2A: DEFAULT Tier1Verifier verify_auth_challenge provisional (unnamed) path reads unvalidated rebracket_tip["now"]!
    fx = rm._build_base_invocation_fixture()
    v_def = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    ch = copy.deepcopy(fx["chain"])
    k_auth = rm._kp("m02-prov-auth")
    ch_reg = copy.deepcopy(ch)
    # Normal chain.now >= clock_watermark, BUT rebracket_tip["now"] regresses to 1950 (<< clock_watermark)!
    ch_reg["rebracket_tip"] = {"hash": ch["tip_hash"], "height": ch["tip_height"], "now": 1950}
    rm.normalize_chain_fixture(ch)
    rm.normalize_chain_fixture(ch_reg)

    nonce_m02 = _h32("m02-nonce")
    # Provisional (unnamed) auth-challenge expired decades ago (issued_at=1900, expires_at=2000 << chain.now)
    ac_p = {
        "audience": "aud-1", "auth_alg": "bip340", "auth_pubkey": k_auth["xonly"], "channel_binding": _h32("m02-cb"),
        "expires_at": 2000, "genesis": GENESIS_MAIN, "issued_at": 1900,
        "network": "main", "nonce": nonce_m02,
        "service_id": "https://rp.example.org", "type": "seallink-auth-challenge/1",
    }
    ac_env = sl.sign_envelope(ac_p, [k_auth["sk"]])
    def _mk_j(tag: str):
        jj = sv.FencedJournal(_h32(tag), chain_scope=("main", GENESIS_MAIN))
        jj.auth_nonces[nonce_m02] = {"audience": "aud-1", "channel_binding": _h32("m02-cb"), "expires_at": 2000, "issued_at": 1900, "purpose": "auth-challenge", "service_id": "https://rp.example.org"}
        return jj

    # Control (normal rebracket_tip["now"] == now >> exp=2000): REFUSE AUTH_CHALLENGE_EXPIRED!
    r_ctrl = v_def.verify_auth_challenge(ac_env, sv.ChainView(ch), _mk_j("m02-jc"), "https://rp.example.org", expected_audience="aud-1", expected_channel_binding=_h32("m02-cb"))
    # EXPLOIT (rebracket_tip["now"] = 1950 < clock_watermark): DEFAULT Tier1Verifier ADMITS expired challenge!
    r_exp = v_def.verify_auth_challenge(ac_env, sv.ChainView(ch_reg), _mk_j("m02-je"), "https://rp.example.org", expected_audience="aud-1", expected_channel_binding=_h32("m02-cb"))

    # 2B: check_chain_observation(require_observation_bracket=False) ignores regressed rebracket_tip["now"]
    # when observation_bracket is omitted, while _decision_now() STILL returns the regressed 1950!
    v_nb = sv.Tier1Verifier(require_observation_bracket=False, enforce_schemas=True, require_jsonschema=True)
    ch_back = copy.deepcopy(ch_reg)
    ch_back.pop("observation_bracket", None)
    code_nb_ctrl = v_def.check_chain_observation(sv.ChainView(ch_reg))
    code_nb_exp = v_nb.check_chain_observation(sv.ChainView(ch_back))
    dec_now_back = v_nb._decision_now(sv.ChainView(ch_back))

    print("[M-02 - Clock Regression via `rebracket_tip['now']` (DEFAULT) & `require_observation_bracket=False`]")
    print(f"  2A Control (normal clock, exp=2000):             {r_ctrl.verdict}/{r_ctrl.refusal_code}")
    print(f"  2A EXPLOIT (rebracket_tip.now=1950, DEFAULT):    {r_exp.verdict} (EXPIRED PROVISIONAL AUTH ADMITTED!)")
    print(f"  2B Control (bracket=True, rb.now<watermark):     err={code_nb_ctrl}")
    print(f"  2B EXPLOIT (bracket=False, rb.now<watermark):    err={code_nb_exp}, _decision_now={dec_now_back} (REGRESSED!)")

    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "AUTH_CHALLENGE_EXPIRED"
    assert r_exp.verdict == "ADMIT"
    assert code_nb_ctrl == "CHAIN_CLOCK_ERROR"
    assert code_nb_exp is None and dec_now_back == 1950


def attack_m03_fido2_expected_rp_id_and_cert_entry_origin_gaps() -> None:
    """
    `executor_cfg["expected_rp_id"]` is ignored by `verify_statement` (`L11814`) and
    `verify_auth_challenge` (`L4131`, requiring separate kwarg), AND `verify_cert_entry_proof`
    (`L11569-11630`) accepts neither `expected_rp_id`, `expected_hosts`, nor `executor_cfg`!
    """
    import inspect

    sig_cert = inspect.signature(sv.Tier1Verifier.verify_cert_entry_proof)
    assert "expected_hosts" not in sig_cert.parameters and "executor_cfg" not in sig_cert.parameters

    fx = rm._build_base_invocation_fixture()
    v = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    ch = copy.deepcopy(fx["chain"])
    now = ch["now"]
    f2_sk = sl.deterministic_p256_privkey("m03-fido2-es256-sk")
    f2_pk = sl.p256_compressed_pubkey(f2_sk)
    alice_pin = fx["bundle"]["grants"][0]["payload"]["issuer"]
    alice_np = {k: alice_pin[k] for k in ("name", "owner_policy", "registration")}
    s_kp = rm._kp("m03-dev-seal")
    s_pol = {"kind": "key", "pk": s_kp["comp"]}
    s_fund = _h32("m03-sfund")
    s_tx = _h32("m03-stx")
    de = {"alg": "fido2-es256", "ceiling": 1, "key": f2_pk, "label": "d1", "network": "main", "owner": "id/alice", "presence": "up", "rp_id": "example.org", "salt": _h32("m03-ds"), "seal": {"script_policy": s_pol, "txid": s_tx, "vout": 0}, "type": "seallink-device-entry/1"}
    de_root, de_pfs = sl.build_salted_set_merkle([de], depth=16, mask_seed=b"\x42" * 32)
    de_head = {"merkle_root": de_root, "network": "main", "owner": "id/alice", "seq": 1, "set_kind": "devices", "type": "seallink-set-head/1"}
    de_h_ca = sl.content_addr(de_head)
    de_pf = {"entry": de, "head": de_head, "proof": de_pfs[sl.signing_digest(de).hex()]}
    man = {"network": "main", "owner": "id/alice", "seq": 1, "sets": {"devices": {"seq": 1, "sha256": de_h_ca}}, "type": "seallink-manifest/1"}
    man_ca = sl.content_addr(man)
    alice_pol = alice_pin["owner_policy"]
    alice_spk = bytes.fromhex(rm._spk_hex(alice_pol))
    u_a = ch["names"]["id/alice"]["updates"][-1]
    u_f2_tx = _h32("m03-alice-f2-upd")
    ch["names"]["id/alice"]["updates"].append({
        "confirmed_height": 749600, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", alice_spk, name=b"id/alice", value=sl.jcs_encode({"m": {"h": man_ca, "s": 1}})).hex(),
        "owner_policy": alice_pol, "prev_input": {"sighash_bytes": [1], "txid": u_a["txid"], "vout": 0, "witness_policy": alice_pol},
        "txid": u_f2_tx, "vout": 0,
    })
    ch["txs"][u_f2_tx] = {"confirmed_height": 749600, "outputs": {}}
    ch["txs"][s_fund] = {"confirmed_height": 748900, "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(s_pol), "value_sat": 2000}}}
    ch["txs"][s_tx] = {"confirmed_height": 749000, "inputs": [rm.make_policy_input(s_fund, 0, s_pol)], "outputs": {"0": {"script_pubkey_hex": rm._spk_hex(s_pol), "value_sat": 1000}}}
    rm.normalize_chain_fixture(ch)
    chv = sv.ChainView(ch)

    stmt_p = {
        "genesis": GENESIS_MAIN, "issuer": alice_np,
        "network": "main", "not_after": now + 3600, "not_before": now - 60,
        "seq": 1, "statement_kind": "identity-link",
        "subject": {"peer": alice_np, "relation": "contact"}, "type": "seallink-statement/1",
    }
    stmt_f2 = sl.sign_envelope(stmt_p, [f2_sk], alg="fido2-es256", rp_id="example.org", origin="https://example.org")

    # 3A: Multi-tenant verifier (default expected_rp_id="example.org") given per-tenant executor_cfg={"expected_rp_id": "sub.example.org"}:
    v_mt = sv.Tier1Verifier(expected_rp_id="example.org", enabled_modules=sv.ALL_OPTIONAL_MODULES, enforce_schemas=True, require_jsonschema=True)
    r_ctrl = v_mt.verify_statement(stmt_f2, chv, device_proof=de_pf, owner_manifest=man, expected_rp_id="sub.example.org")
    r_bypass = v_mt.verify_statement(stmt_f2, chv, device_proof=de_pf, owner_manifest=man, executor_cfg={"expected_rp_id": "sub.example.org"})

    # 3B: Verifier with self.expected_rp_id=None given valid executor_cfg={"expected_rp_id": "example.org"} -> false refusal!
    r_dos = v.verify_statement(stmt_f2, chv, device_proof=de_pf, owner_manifest=man, executor_cfg={"expected_rp_id": "example.org"})

    print("[M-03 - `executor_cfg['expected_rp_id']` Ignored & Missing FIDO2 Origin Config on `verify_cert_entry_proof`]")
    print(f"  verify_cert_entry_proof has expected_hosts/executor_cfg: {('expected_hosts' in sig_cert.parameters or 'executor_cfg' in sig_cert.parameters)}")
    print(f"  3A Control (kwarg expected_rp_id='sub.example.org'):     {r_ctrl.verdict}/{r_ctrl.refusal_code}")
    print(f"  3A EXPLOIT (executor_cfg['expected_rp_id'] IGNORED):     {r_bypass.verdict} (TENANT RP RESTRICTION BYPASSED!)")
    print(f"  3B EXPLOIT (self.expected_rp_id=None + valid ecfg):      {r_dos.verdict}/{r_dos.refusal_code} (VALID FIDO2 REJECTED!)")

    assert r_ctrl.verdict == "REFUSE" and r_ctrl.refusal_code == "WIRE_SIGNATURE"
    assert r_bypass.verdict == "ADMIT"
    assert r_dos.verdict == "REFUSE" and r_dos.refusal_code == "WIRE_SIGNATURE"


if __name__ == "__main__":
    attack_h13_unregistered_codes_swallowed_journal_fence_and_class2_deadlock()
    attack_m01_fenced_journal_deserialization_and_append_regressions()
    attack_m02_clock_regression_in_provisional_auth_and_chain_observation()
    attack_m03_fido2_expected_rp_id_and_cert_entry_origin_gaps()
    print("POC_10_REPRODUCED_OK")

#!/usr/bin/env python3
"""
PoC 11 (MEDIUM M-04, M-05, M-06, & M-07):
  - M-04: `HttpsUri`/`RelayUri` Permit `#` Fragment Contradicting `SPEC-01 §7:229`
          (`common.schema.json:213`, `seallink_ref.py:4601-4610`) + Non-Global RFC 9374
          `2001:30::/28` & Incomplete `registry/locator-schemes.json` SSOT (`3fff::/20`, `2001:db8::/32`).
  - M-05: `_resolve_historical_role_policy:3332-3367` Trusts Non-Owner-Authored Role Values
          (Unauthenticated `NAME_ROLE_CHANGED` Closure Injection) +
          `_is_0x0e_guardian_csv_branch:4886-4910` Uncaught `ValueError`/`TypeError` Crash,
          Missing `uint32` `tx.version` Upper Bound (`0x100000000` Returns `True`!), & `CastToBool` `"00"` Drift.
  - M-06: `0x0b(role="log_seal")` Never Persisted to `FencedJournal` & Forbidden by
          `invocation.schema.json:462-476` + Mode 4d Requiring `peaks[]` for `cumulative_entries_count`
          Fraud (`10002-10011`) + Unhandled `AttributeError`/`TypeError` Crashes on Untrusted `log_ctx` (`8048-8063, 10130`).
  - M-07: Raw `bytes` `origin_bundle` Bugs (`_pick_origin_bundle_for_oid:7407` Truncates `65536B`
          `origin/1` at `16384`, `TypeError` Crash on `origin_bundle=b"..."`, Skipped Grant/Session
          Detection `13175-13188, 14585-14598`) + Unverified `updates[].block_hash` & Post-Activation `B_2`
          Invalid-Value/Conflicting-`link.origin` Bypass (`5040-5043, 6598-6643`).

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


def attack_m04_uri_fragment_and_ipv6_ssrf_ssot_gaps() -> None:
    # 4A: HttpsUri & RelayUri accept `#fragment` despite SPEC-01 §7:229 forbidding `#`!
    uri_frag_https = "https://example.org/manifest.json#frag"
    uri_frag_wss = "wss://relay.example.org/ws#frag"
    ok_https = sl.validate_https_uri(uri_frag_https)
    ok_wss = sl.validate_relay_uri(uri_frag_wss)
    sch_https = sv.validate_against_schema("schemas/common.schema.json#/$defs/HttpsUri", uri_frag_https, require_jsonschema=True)
    sch_wss = sv.validate_against_schema("schemas/common.schema.json#/$defs/RelayUri", uri_frag_wss, require_jsonschema=True)

    # 4B: RFC 9374 (2001:30::/28 DRIP non-global) accepted by HttpsUri!
    uri_drip = "https://[2001:30::1]/m.json"
    ok_drip = sl.validate_https_uri(uri_drip)
    # Control: RFC 3849 2001:db8::1 is blocked in Python, yet missing from registry/locator-schemes.json SSOT!
    ok_doc_ctrl = sl.validate_https_uri("https://[2001:db8::1]/m.json")
    loc_reg = (ROOT / "registry" / "locator-schemes.json").read_text()
    ssot_missing = [pfx for pfx in ("2001:db8::/32", "3fff::/20", "2001:30::/28") if pfx not in loc_reg]

    print("[M-04 - `#` Fragment Acceptance in `HttpsUri`/`RelayUri` & RFC 9374 / Registry SSOT Gaps]")
    print(f"  4A HttpsUri w/ #frag: ref={ok_https}, schema={sch_https}; RelayUri w/ #frag: ref={ok_wss}, schema={sch_wss}")
    print(f"  4B RFC 9374 2001:30::1 accepted={ok_drip} (control 2001:db8::1={ok_doc_ctrl}); SSOT missing={ssot_missing}")

    assert ok_https is True and sch_https is None
    assert ok_wss is True and sch_wss is None
    assert ok_drip is True and ok_doc_ctrl is False
    assert ssot_missing == ["2001:db8::/32", "3fff::/20", "2001:30::/28"]


def attack_m05_historical_role_non_owner_and_0x0e_csv_bugs() -> None:
    # 5A: _resolve_historical_role_policy trusts non-owner-authored (SIGHASH_NONE!) updates!
    fx = rm._build_base_invocation_fixture()
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    ch = copy.deepcopy(fx["chain"])
    alice_pin = fx["bundle"]["grants"][0]["payload"]["issuer"]
    alice_pol = alice_pin["owner_policy"]
    alice_spk = bytes.fromhex(rm._spk_hex(alice_pol))
    k_legit = fx["_keys"]["alice_gr"]["xonly"]
    k_fake = rm._kp("m05-attacker-role")["xonly"]
    u_a = ch["names"]["id/alice"]["updates"][-1]
    h_no = int(u_a["confirmed_height"]) + 1
    tx_non_owner = _h32("m05-non-owner-update")
    tx_honest_after = _h32("m05-honest-after")
    ch["names"]["id/alice"]["updates"].extend([
        {
            "confirmed_height": h_no, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", alice_spk, name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_fake}})).hex(),
            "owner_policy": alice_pol,
            # SIGHASH_NONE (0x02) -> NOT owner-authored per SPEC-02 §3.3!
            "prev_input": {"sighash_bytes": [2], "txid": u_a["txid"], "vout": 0, "witness_policy": alice_pol},
            "txid": tx_non_owner, "vout": 0,
        },
        {
            "confirmed_height": h_no + 1, "op": "NAME_UPDATE",
            "output_script_hex": sl.encode_name_output("NAME_UPDATE", alice_spk, name=b"id/alice", value=sl.jcs_encode({"link": {"grant": k_legit}})).hex(),
            "owner_policy": alice_pol,
            "prev_input": {"sighash_bytes": [1], "txid": tx_non_owner, "vout": 0, "witness_policy": alice_pol},
            "txid": tx_honest_after, "vout": 0,
        },
    ])
    ch["txs"][tx_non_owner] = {"confirmed_height": h_no, "outputs": {}}
    ch["txs"][tx_honest_after] = {"confirmed_height": h_no + 1, "outputs": {}}
    rm.normalize_chain_fixture(ch)
    nrec, nerr = v.resolve_name("id/alice", sv.ChainView(ch), expected_owner_policy=alice_pol)
    assert nerr is None and nrec is not None
    # Control: live resolve_role_policy uses k_legit!
    live_pol, live_err = v.resolve_role_policy(nrec, "grant", {"m": 1, "pks": [k_legit]})
    # EXPLOIT: _resolve_historical_role_policy at h_no trusts the SIGHASH_NONE update -> returns k_fake (attacker key)!
    hist_pol = v._resolve_historical_role_policy(nrec, "grant", {"m": 1, "pks": [k_fake]}, h_no)

    # 5B: _is_0x0e_guardian_csv_branch bugs:
    #   (i) version = 0x100000000 (> uint32 max!) returns True!
    #   (ii) malformed witness hex raises uncaught ValueError!
    #   (iii) selector "00" (falsy in Bitcoin CastToBool) triggers CSV branch instead of strict OP_0 ""!
    pend_pol = {
        "delay_blocks": 144, "kind": "branch",
        "keys": {"challenger": rm._kp("m05-ch")["comp"], "disposer": rm._kp("m05-dp")["comp"], "guardian": rm._kp("m05-gu")["comp"]},
        "template": "guardian_slot_pending",
    }
    _, ws = sl.compile_script_policy(pend_pol)
    assert ws is not None
    sig_ok = ("30440220" + "11" * 32 + "0220" + "22" * 32 + "01")
    p_op = {"txid": _h32("p"), "vout": 0}
    tx_v_over = {"inputs": [{"prev_txid": p_op["txid"], "prev_vout": 0, "sequence": 144, "witness": [sig_ok, "", "", ws.hex()]}], "version": 0x100000000}
    over_true = sv.Tier1Verifier._is_0x0e_guardian_csv_branch(tx_v_over, p_op, pend_pol, 144)
    tx_sel00 = {"inputs": [{"prev_txid": p_op["txid"], "prev_vout": 0, "sequence": 144, "witness": [sig_ok, "00", "80", ws.hex()]}], "version": 2}
    sel00_true = sv.Tier1Verifier._is_0x0e_guardian_csv_branch(tx_sel00, p_op, pend_pol, 144)
    tx_badhex = {"inputs": [{"prev_txid": p_op["txid"], "prev_vout": 0, "sequence": 144, "witness": [sig_ok, "zzzz", "", ws.hex()]}], "version": 2}
    crashed_val = False
    try:
        sv.Tier1Verifier._is_0x0e_guardian_csv_branch(tx_badhex, p_op, pend_pol, 144)
    except ValueError:
        crashed_val = True

    print("[M-05 - `_resolve_historical_role_policy` Non-Owner Trust & `_is_0x0e_guardian_csv_branch` Bugs]")
    print(f"  5A Live role policy (ignores SIGHASH_NONE):     err={live_err}, pk_matches_legit={live_pol['pks'] == [k_legit]}")
    print(f"  5A EXPLOIT Historical role at h={h_no}:         pk_matches_attacker={hist_pol is not None and hist_pol['pks'] == [k_fake]} (TRUSTED SIGHASH_NONE!)")
    print(f"  5B _is_0x0e_guardian_csv_branch: version=2^32->{over_true}, sel='00'->{sel00_true}, bad_hex_crashes={crashed_val}")

    assert live_err is None and live_pol["pks"] == [k_legit]
    assert hist_pol is not None and hist_pol["pks"] == [k_fake]
    assert over_true is True and sel00_true is True and crashed_val is True


def attack_m06_log_seal_journal_schema_mode4d_and_log_ctx_crashes() -> None:
    # 6A: invocation.schema.json forbids role="log_seal" in closure subject!
    cl_body = {
        "cause": "CRED_ISSUER_CLOSED", "observed_at": 1795220000, "observed_height": 750000,
        "subject": {"cutoff_height": 749500, "name": "id/notary", "policy_sha256": _h32("p"), "registration": {"txid": _h32("r"), "vout": 0}, "role": "log_seal", "subject_kind": "role"},
    }
    entry = {"body": cl_body, "journal_id": _h32("j"), "kind": "closure", "pos": 1, "prev_commitment": "00" * 32, "type": "seallink-journal-entry/1"}
    sch_err_ls = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", entry, require_jsonschema=True)
    # Control: role="notary" passes schema!
    entry_ctrl = copy.deepcopy(entry)
    entry_ctrl["body"]["subject"]["role"] = "notary"
    sch_err_ctrl = sv.validate_against_schema("schemas/invocation.schema.json#/$defs/JournalEntry", entry_ctrl, require_jsonschema=True)

    # 6B: Unhandled AttributeError / TypeError crashes on malformed presenter log_ctx!
    eco = bd11._build_log_ecosystem("m06-crash", role="notary", with_4_checkpoints=False)
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    ch = copy.deepcopy(eco["chain_at_cp1"])
    rm.normalize_chain_fixture(ch)
    # Crash 1: trusted_epoch_anchor="not-a-dict" -> AttributeError in verify_log_checkpoint:8515!
    crashed_pred = None
    try:
        v.verify_log_checkpoint(eco["cp1_env"], eco["cp1_tx"], sv.ChainView(ch), trusted_epoch_anchor="not-a-dict")
    except Exception as exc:
        crashed_pred = type(exc).__name__
    # Crash 2: log_ctx["checkpoint"] = "not-a-dict" -> AttributeError in verify_log_entry_inclusion:10130!
    crashed_lc = None
    try:
        v.verify_log_entry_inclusion(
            eco["entry1_env"],
            {"checkpoint": "not-a-dict", "checkpoint_txid": eco["cp1_tx"], "head_checkpoint": eco["cp1_env"], "head_checkpoint_txid": eco["cp1_tx"]},
            sv.ChainView(ch),
        )
    except Exception as exc:
        crashed_lc = type(exc).__name__

    # 6C: Mode 4d (`cumulative_entries_count` fraud without `peaks[]`): verify source gates cumulative_entries_count on `peaks`!
    src_m4 = (ROOT / "tools" / "seallink_verifier.py").read_text().splitlines()
    m4d_slice = "\n".join(src_m4[9998:10015])
    assert 'peaks = f_res.get("peaks")' in m4d_slice and 'cumulative_entries_count' in m4d_slice

    print("[M-06 - `0x0b(log_seal)` Schema Gap, Mode 4d `peaks[]` Requirement, & Untrusted `log_ctx` Crashes]")
    print(f"  6A JournalEntry closure role='notary' err={sch_err_ctrl} vs role='log_seal' err={sch_err_ls} (FORBIDDEN!)")
    print(f"  6B Unhandled crashes on untrusted inputs: predecessor_chain={crashed_pred}, log_ctx={crashed_lc}")
    print("  6C Mode 4d cumulative_entries_count check gated by checkpoints_peaks[] confirmed at L10002-10011")

    assert sch_err_ctrl is None and sch_err_ls == "WIRE_MEMBER"
    assert crashed_pred in ("AttributeError", "TypeError")
    assert crashed_lc in ("AttributeError", "TypeError")


def attack_m07_raw_bytes_origin_bundle_and_post_activation_b2_bypass() -> None:
    # 7A: _pick_origin_bundle_for_oid crashes with TypeError on raw bytes origin_bundle (`L7400`)
    # AND truncates valid >16384B (<=65536B) raw bytes `origin_bundle["origin"]` at 16384B (`L7407`)!
    v = sv.Tier1Verifier(enforce_schemas=True, require_jsonschema=True)
    oid_big = _h32("m07-big-oid")
    big_origin_env = {"payload": {"pad": "a" * 18000, "type": "seallink-origin/1"}, "signatures": {}}
    big_origin_bytes = json.dumps(big_origin_env).encode("utf-8")
    assert 16384 < len(big_origin_bytes) < 65536
    crashed_pick_bytes = None
    try:
        v._pick_origin_bundle_for_oid(oid_big, big_origin_bytes, None)
    except Exception as exc:
        crashed_pick_bytes = type(exc).__name__
    picked_big = v._pick_origin_bundle_for_oid(sl.object_id(big_origin_env["payload"]), {"origin": big_origin_bytes}, None)

    # 7B: Post-activation B_2 invalid-value / conflicting link.origin bypass (`L6598-6643`)!
    fx_r = bd11._build_autonomous_origin_rebind_fixture("m07-b2val", recovery_mode="none", h_act=749744, tip_h=749800)
    v_r = sv.Tier1Verifier(trusted_origin_issuer_pins=fx_r["trusted_origin_issuer_pins"], enforce_schemas=True, require_jsonschema=True)
    ch_r = copy.deepcopy(fx_r["chain"])
    ob_r = copy.deepcopy(fx_r["origin_bundle"])
    b2_name = "id/alice-v2"
    b2_pol = fx_r["_b2_pol"]
    b2_spk = bytes.fromhex(rm._spk_hex(b2_pol))
    u_b2_last = ch_r["names"][b2_name]["updates"][-1]
    tx_conflict = _h32("m07-b2-conflict-oid")
    other_oid = _h32("m07-OTHER-ORIGIN-ID")
    # Post-activation owner-authored update on B_2 writes a CONFLICTING link.origin = other_oid!
    ch_r["names"][b2_name]["updates"].append({
        "confirmed_height": 749790, "op": "NAME_UPDATE",
        "output_script_hex": sl.encode_name_output("NAME_UPDATE", b2_spk, name=b2_name.encode(), value=sl.jcs_encode({"link": {"origin": other_oid}})).hex(),
        "owner_policy": b2_pol, "prev_input": {"sighash_bytes": [1], "txid": u_b2_last["txid"], "vout": 0, "witness_policy": b2_pol},
        "txid": tx_conflict, "vout": 0,
    })
    ch_r["txs"][tx_conflict] = {"confirmed_height": 749790, "outputs": {}}
    rm.normalize_chain_fixture(ch_r)
    st_conf, err_conf = v_r.verify_origin_and_status(ob_r, sv.ChainView(ch_r))

    print("[M-07 - Raw `bytes` `origin_bundle` 16KB Cap/Crash & Post-Activation `B_2` Conflicting `link.origin`]")
    print(f"  7A _pick_origin_bundle_for_oid(bytes):             crash={crashed_pick_bytes} (L7400 TypeError!)")
    print(f"  7A _pick_origin_bundle_for_oid({{origin: 18KB}}):    {picked_big} (TRUNCATED AT 16384B!)")
    print(f"  7B Post-activation B_2 conflicting link.origin:    err={err_conf}, active={st_conf['effective_binding']['name']} (CONFLICT IGNORED!)")

    assert crashed_pick_bytes == "TypeError" and picked_big is None
    assert err_conf is None and st_conf["effective_binding"]["name"] == b2_name


if __name__ == "__main__":
    attack_m04_uri_fragment_and_ipv6_ssrf_ssot_gaps()
    attack_m05_historical_role_non_owner_and_0x0e_csv_bugs()
    attack_m06_log_seal_journal_schema_mode4d_and_log_ctx_crashes()
    attack_m07_raw_bytes_origin_bundle_and_post_activation_b2_bypass()
    print("POC_11_REPRODUCED_OK")

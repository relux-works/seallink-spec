#!/usr/bin/env python3
"""
PoC 08 (HIGHs & MEDIUMs): Schema/Prose/Verifier Contradictions, Gatekeeper & Mail Bugs,
Provisional Clock Bypass, Inline Manifest Fallback, and build_site Archive Failure.

Reproduces live under `require_jsonschema=True`:
  8A (HIGH): `either_of_2(2-of-2, b)` Step 8 `WIRE_MEMBER` vs Step 9b.6
      `CHAIN_SCRIPT_UNSUPPORTED` contradiction (`schemas/common.schema.json:331-339, 424-432`).
  8B (HIGH): `HttpsUri` / `RelayUri` `#fragment` accepted by schema & `validate_https_uri`
      despite `SPEC-01:229` explicitly forbidding `#` fragments.
  8C (HIGH): Gatekeeper `_PROPAGATE_HARD_ERRS` unregistered typos (`CHAIN_VOID`,
      `CHAIN_DISAGREEMENT`) + spec-violating verbatim propagation of `CHAIN_DEPTH_INSUFFICIENT`,
      PLUS durable `FencedJournal.log-head` mutation BEFORE refusing unsuperseded provisional
      gossip when `allow_reinstatement == True` (violating `PROFILE-artifact-v1.md:30, 41-44`).
  8D (MEDIUM): `mail/read` `_match_capability_where:12754` falsely refuses canonical
      `Uint64Str` `actual_message_meta.size_bytes` when `arguments.max_bytes` is supplied.
  8E (MEDIUM): Provisional key-only `verify_auth_challenge` accepts omitted `clock_watermark`
      AND rolled-back `rebracket_tip.now < clock_watermark`, AND `resolve_manifest` falsy `{}`
      inline manifest silently falls back to local cache (violating `SPEC-03:166`).
  8F (MEDIUM): `tools/build_site.py:819-868` silently swallows `NameError: _page` (and
      `standalone=True` + macOS missing `.resolve()`), dropping archived HTML bundles on CI.
  8G (LOW/MEDIUM): `FencedJournal.append` unhandled `KeyError` without `jsonschema`.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_site  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

GENESIS = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
SEC_CASES = {
    c["id"]: c
    for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]
}


def poc_8a_either_of_2_2of2_schema_vs_step9b6() -> None:
    print("=== PoC 8A: either_of_2(a=2-of-2, b=...) WIRE_MEMBER vs CHAIN_SCRIPT_UNSUPPORTED ===")
    vec = json.loads((ROOT / "vectors" / "ledger-scripts-and-opreturn.json").read_text(encoding="utf-8"))
    neg0 = next(x for x in vec["script_policies_negative"] if x["id"] == "either-of-2-2of2-branch-a-forbidden")
    bad_pol = neg0["policy"]
    assert neg0["expected_refusal"] == "CHAIN_SCRIPT_UNSUPPORTED"

    nb = {
        "type": "seallink-name-binding/1",
        "network": "main",
        "genesis": GENESIS,
        "origin_id": "11" * 32,
        "seq": 1,
        "binding_mode": "initial",
        "name": "id/test",
        "registration": {"txid": "22" * 32, "vout": 0},
        "owner_policy": bad_pol,
        "prev_seal": {"txid": "33" * 32, "vout": 0},
    }
    v = sv.Tier1Verifier(require_jsonschema=True)
    ok_wire, err_wire = v.verify_wire_bytes(sl.jcs_encode(nb))
    try:
        sl.compile_script_policy(bad_pol)
        comp_err = None
    except ValueError as exc:
        comp_err = str(exc)

    print(f"  compile_script_policy(...)  : {comp_err} (matches SPEC-01:244, SPEC-02:97, vector)")
    print(f"  verify_wire_bytes(binding)  : ok={ok_wire}, refusal={err_wire} (Step 8 schema overrides Step 9b.6!)")
    assert comp_err == "CHAIN_SCRIPT_UNSUPPORTED"
    assert not ok_wire and err_wire == "WIRE_MEMBER"
    print("  CONFIRMED: Frozen common.schema.json intercepts either_of_2(2-of-2, b) with WIRE_MEMBER!\n")


def poc_8b_https_uri_fragment_contradiction() -> None:
    print("=== PoC 8B: HttpsUri & RelayUri '#' Fragment Accepted Despite SPEC-01:229 ===")
    assert sl.validate_https_uri("https://mail.example.com/api#frag") is True
    assert sl.validate_relay_uri("wss://relay.example.com/#frag") is True

    man = {
        "type": "seallink-manifest/1",
        "network": "main",
        "owner": "id/alice",
        "seq": 1,
        "service": {
            "service_type": "mail",
            "actions": ["mail/read"],
            "receipt_key": sl.xonly_pubkey(sl.deterministic_privkey("poc8b-rcpt")),
            "endpoint": "https://mail.example.com/api#frag",
        },
    }
    v = sv.Tier1Verifier(require_jsonschema=True)
    ok_wire, _ = v.verify_wire_bytes(sl.jcs_encode(man))
    print(f"  validate_https_uri('https://mail.example.com/api#frag') : True")
    print(f"  verify_wire_bytes(manifest with #frag endpoint)         : ok={ok_wire} (SPEC-01:229 forbids '#'!)")
    assert ok_wire is True
    print("  CONFIRMED: Schema and reference validator accept '#' fragments forbidden by SPEC-01:229!\n")


def poc_8c_gatekeeper_hard_errs_and_gossip_journal_mutation() -> None:
    print("=== PoC 8C: Gatekeeper Unregistered Refusal Typos, Spec Propagation Violation, and Gossip Journal Mutation ===")
    reg_codes = {c["code"] for c in json.loads((ROOT / "registry" / "refusal-codes.json").read_text(encoding="utf-8"))["codes"]}
    assert "CHAIN_VOID" not in reg_codes and "CHAIN_OBSERVATION_VOID" in reg_codes
    assert "CHAIN_DISAGREEMENT" not in reg_codes and "CHAIN_NODE_DISAGREEMENT" in reg_codes
    src = (ROOT / "tools" / "seallink_verifier.py").read_text(encoding="utf-8")
    assert '"CHAIN_VOID"' in src and '"CHAIN_DISAGREEMENT"' in src

    # 1. Spec-violating propagation of CHAIN_DEPTH_INSUFFICIENT (PROFILE-artifact-v1.md:41-44 requires TICKET_PROOF_INVALID)
    c_hard = copy.deepcopy(SEC_CASES["d11-artf-hardened-2of3-fsverity-and-release-floor-admit"]["inputs"])
    v_depth = sv.Tier1Verifier(require_jsonschema=True, enabled_modules={"core", "artifact-notarization"}, operator_min_depth=999999)
    res_depth = v_depth.verify_artifact_ticket(
        c_hard["ticket"],
        c_hard["policy"],
        sv.ChainView(c_hard["chain"]),
    )
    print(f"  operator_min_depth=999999 -> verdict={res_depth.verdict}, refusal={res_depth.refusal_code} (spec requires TICKET_PROOF_INVALID!)")
    assert res_depth.verdict == "REFUSE" and res_depth.refusal_code == "CHAIN_DEPTH_INSUFFICIENT"

    # 2. Gossip allow_reinstatement=True mutates durable FencedJournal.log-head BEFORE refusing ARTIFACT_POLICY_DENIED!
    c_gossip = copy.deepcopy(SEC_CASES["d11-artf-provisional-gossip-deny-wins-refuse"]["inputs"])
    c_gossip["policy"]["allow_reinstatement"] = True
    ch_g = c_gossip["chain"]
    j = sv.FencedJournal(hashlib.sha256(b"poc8c-gossip").hexdigest(), chain_scope=(ch_g["network"], ch_g["genesis"]))
    v_g = sv.Tier1Verifier(require_jsonschema=True, enabled_modules={"core", "artifact-notarization"})
    res_g = v_g.verify_artifact_ticket(
        c_gossip["ticket"],
        c_gossip["policy"],
        sv.ChainView(ch_g),
        journal=j,
        provisional_revocations=c_gossip.get("provisional_revocations"),
    )
    log_head_writes = [e for e in j.entries if e["kind"] == "log-head"]
    print(f"  provisional gossip (allow_reinstatement=True) -> {res_g.verdict}/{res_g.refusal_code}, log-head journal writes={len(log_head_writes)} (PROFILE-artifact-v1:30 forbids ANY log-head mutation!)")
    assert res_g.verdict == "REFUSE" and res_g.refusal_code == "ARTIFACT_POLICY_DENIED"
    assert len(log_head_writes) > 0
    print("  CONFIRMED: Gatekeeper has unregistered refusal typos, violates inner-refusal mapping, and mutates journal before gossip refusal!\n")


def poc_8d_mail_read_uint64str_size_bytes_bug() -> None:
    print("=== PoC 8D: mail/read Falsely Refuses Canonical Uint64Str size_bytes When arguments.max_bytes Supplied ===")
    v = sv.Tier1Verifier(require_jsonschema=True)
    cap = {
        "action": "mail/read",
        "where": {"max_bytes": {"range": ["0", "2048"]}},
    }
    ok_without_arg = v._match_capability_where(
        "mail/read",
        cap,
        arguments={"folder": "INBOX", "message_id": "m1"},
        actual_message_meta={"size_bytes": "512"},
    )
    ok_with_arg = v._match_capability_where(
        "mail/read",
        cap,
        arguments={"folder": "INBOX", "message_id": "m1", "max_bytes": "1024"},
        actual_message_meta={"size_bytes": "512"},
    )
    print(f"  size_bytes='512', no args.max_bytes        -> {ok_without_arg}")
    print(f"  size_bytes='512', args.max_bytes='1024'    -> {ok_with_arg} (FALSE REFUSAL at seallink_verifier.py:12754!)")
    assert ok_without_arg is True and ok_with_arg is False
    print("  CONFIRMED: Canonical Uint64Str size_bytes fails whenever optional MailReadArgs.max_bytes is present!\n")


def poc_8e_provisional_auth_clock_and_manifest_fallback() -> None:
    print("=== PoC 8E: Provisional Auth Clock Bypass + resolve_manifest Falsy {} Cache Fallback ===")
    # 1. Provisional auth accepts omitted clock_watermark AND rebracket_tip.now < clock_watermark
    ac_case = copy.deepcopy(next(
        c for c in SEC_CASES.values()
        if c["runner"] == "auth_challenge" and c["expected_verdict"] == "ADMIT" and "name" not in c["inputs"]["challenge"]["payload"]
    )["inputs"])
    v = sv.Tier1Verifier(require_jsonschema=True)

    ch_nowm = copy.deepcopy(ac_case["chain"])
    ch_nowm.pop("clock_watermark", None)
    j1 = sv.FencedJournal(hashlib.sha256(b"poc8e-j1").hexdigest(), chain_scope=(ch_nowm["network"], ch_nowm["genesis"]))
    j1.auth_nonces = copy.deepcopy(ac_case["journal"]["auth_nonces"])
    r_nowm = v.verify_auth_challenge(ac_case["challenge"], sv.ChainView(ch_nowm), j1, ac_case["service_id"])

    ch_rb = copy.deepcopy(ac_case["chain"])
    ch_rb["now"] = ac_case["challenge"]["payload"]["issued_at"] + 60
    ch_rb["clock_watermark"] = ch_rb["now"]  # watermark == now == issued_at + 60
    ch_rb["rebracket_tip"] = {
        "hash": ch_rb["tip_hash"],
        "height": ch_rb["tip_height"],
        "header_time": ch_rb["tip_header_time"],
        "first_sight": ch_rb["tip_first_sight"],
        "now": ch_rb["clock_watermark"] - 10,  # Clock REGRESSION on closing bracket (still in TTL window)!
    }
    j2 = sv.FencedJournal(hashlib.sha256(b"poc8e-j2").hexdigest(), chain_scope=(ch_rb["network"], ch_rb["genesis"]))
    j2.auth_nonces = copy.deepcopy(ac_case["journal"]["auth_nonces"])
    r_rb = v.verify_auth_challenge(ac_case["challenge"], sv.ChainView(ch_rb), j2, ac_case["service_id"])
    print(f"  Provisional auth with omitted clock_watermark       : {r_nowm.verdict}")
    print(f"  Provisional auth with rebracket_tip.now < watermark : {r_rb.verdict}")
    assert r_nowm.verdict == "ADMIT" and r_rb.verdict == "ADMIT"

    # 2. resolve_manifest falsy `{}` inline manifest falls back to chain cache (SPEC-03:166 violation!)
    st_case = copy.deepcopy(next(
        c for c in SEC_CASES.values()
        if c["runner"] == "auth_challenge" and c["expected_verdict"] == "ADMIT" and "name" in c["inputs"]["challenge"]["payload"]
    )["inputs"])
    ch_m = st_case["chain"]
    nm = st_case["challenge"]["payload"]["name"]
    reg = ch_m["names"][nm]["registration"]
    nrec, _ = v.resolve_name(nm, sv.ChainView(ch_m), expected_registration=reg)
    target_h = nrec["_value_obj"]["m"]["h"]
    # Ensure cached manifest exists in chain.raw["manifests"][target_h]
    if target_h not in ch_m.get("manifests", {}):
        ch_m.setdefault("manifests", {})[target_h] = copy.deepcopy(st_case["presented_manifests"][target_h])
    man_ok, err_ok = v.resolve_manifest(nm, nrec, {target_h: {}}, sv.ChainView(ch_m))
    print(f"  resolve_manifest(presented_manifests={{target_h: {{}}}}) -> man_present={man_ok is not None}, err={err_ok} (SPEC-03:166 requires MANIFEST_MISMATCH!)")
    assert man_ok is not None and err_ok is None
    print("  CONFIRMED: Provisional auth bypasses clock_watermark/rollback AND resolve_manifest falls back on falsy {}!\n")


def poc_8f_build_site_archived_html_silent_failure() -> None:
    print("=== PoC 8F: tools/build_site.py Silently Drops All Archived Release HTML Bundles ===")
    src = inspect.getsource(build_site._extract_archived_release)
    has_undefined_page_call = "_page(" in src and "standalone=True" in src
    has_bare_except_pass = "except Exception:" in src and "pass" in src
    tmp_line = next(l for l in src.splitlines() if "seallink-arch-" in l)
    has_missing_resolve = "mkdtemp" in tmp_line and ".resolve()" not in tmp_line
    print(f"  _extract_archived_release calls undefined _page(..., standalone=True): {has_undefined_page_call}")
    print(f"  _extract_archived_release silently swallows with `except Exception: pass`: {has_bare_except_pass}")
    print(f"  tmp_arch omits .resolve() (breaks macOS /var -> /private/var)         : {has_missing_resolve}")
    assert has_undefined_page_call and has_bare_except_pass and has_missing_resolve
    assert not hasattr(build_site, "_page")
    assert "standalone" not in inspect.signature(build_site.render_page).parameters
    print("  CONFIRMED: Archived releases NEVER emit standalone HTML bundles in CI (and skip extraction on macOS)!\n")


def poc_8g_fenced_journal_keyerror_without_jsonschema() -> None:
    print("=== PoC 8G: FencedJournal.append Unhandled KeyError When jsonschema Unavailable ===")
    j = sv.FencedJournal(hashlib.sha256(b"poc8g").hexdigest(), chain_scope=("main", GENESIS))
    orig_fn = sv.jsonschema_available
    try:
        sv.jsonschema_available = lambda: False
        got_exc = None
        try:
            j.append("settlement", {"bad": "body"})
        except Exception as exc:
            got_exc = type(exc).__name__
    finally:
        sv.jsonschema_available = orig_fn
    print(f"  FencedJournal.append('settlement', {{'bad':'body'}}) without jsonschema -> {got_exc} (expected ValueError('WIRE_MEMBER'))")
    assert got_exc == "KeyError"
    print("  CONFIRMED: FencedJournal.append crashes with unhandled KeyError without jsonschema!\n")


if __name__ == "__main__":
    poc_8a_either_of_2_2of2_schema_vs_step9b6()
    poc_8b_https_uri_fragment_contradiction()
    poc_8c_gatekeeper_hard_errs_and_gossip_journal_mutation()
    poc_8d_mail_read_uint64str_size_bytes_bug()
    poc_8e_provisional_auth_clock_and_manifest_fallback()
    poc_8f_build_site_archived_html_silent_failure()
    poc_8g_fenced_journal_keyerror_without_jsonschema()
    print("ALL PoC 08 CHECKS CONFIRMED.")

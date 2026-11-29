#!/usr/bin/env python3
"""
PoC 08: LocatorUri SSRF Filter Bypasses (Step 9b), Step 9b Error Precedence
Determinism Violation on Origin/Roster, and Step 9a `_uses_webauthn_fido2`
False-Positive Refusal on Non-FIDO2 Open Maps.

Confirms three concrete vulnerabilities in tools/seallink_verifier.py:
  8A (HIGH): _validate_locator_uri_step9b (lines 66-103) violates SPEC-01 §7
     line 225 ("rejecting ... https:// loopback/link-local literals -> WIRE_STRING")
     and registry/locator-schemes.json:
       - Admits https:// loopback, link-local IMDS, RFC1918, IPv4-mapped IPv6,
         localhost, and out-of-range ports (e.g. https://127.0.0.1/x,
         https://[::1]/x, https://169.254.169.254/latest/meta-data,
         https://[fe80::1]/x, https://[::ffff:127.0.0.1]/x, https://localhost/x,
         https://10.0.0.1/x, https://example.com:999999/x)!
       - Admits blossom:// loopback/link-local/localhost hosts!
       - Admits magnet: BEP-9 indexed tracker/webseed SSRF params (tr.0=, ws.0=,
         xs.0=, as.0=, x.pe.0=) AND semicolon/percent-encoded tracker params
         (;tr=..., %74r=...)!
  8B (MEDIUM): Step 9b determinism violation (SPEC-01 §7: WIRE_INTEGER ->
     WIRE_STRING -> WIRE_KEY -> WIRE_SIGNATURE -> WIRE_CONSTRAINT ->
     CHAIN_SCRIPT_UNSUPPORTED): check_guardian_policy_consistency (which emits
     WIRE_INTEGER for QuorumMap/slot bounds) runs in _check_wire_semantics_post_key
     (lines 1653-1660), AFTER WIRE_KEY (1444), WIRE_SIGNATURE (1446/1456), and
     CHAIN_SCRIPT_UNSUPPORTED (1613). A seallink-origin/1 or
     seallink-guardian-roster/1 with BOTH a QuorumMap WIRE_INTEGER error and a
     WIRE_SIGNATURE / WIRE_KEY / CHAIN_SCRIPT_UNSUPPORTED error returns the
     later code instead of WIRE_INTEGER!
  8C (MEDIUM): _is_opaque_user_map (lines 333-345) omits card.avatars and
     grant.capabilities[].where. Consequently, when optional module
     webauthn-fido2 is disabled, a schema-valid non-FIDO2 seallink-card/1 with
     avatars={"client_data_hex": <AvatarRef>} OR a seallink-grant/1 with custom
     SLIP where={"client_data_hex": {"eq": "x"}} triggers _uses_webauthn_fido2
     (line 358) and falsely refuses ACTION_UNSUPPORTED at Step 9a!
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import build_refusal_matrix as rm
import seallink_ref as sl
import seallink_verifier as sv


def _h32(label: str) -> str:
    return sl.sha256(f"poc08:{label}".encode("utf-8")).hex()


def _base_card(url: str) -> dict:
    return {
        "contact": "alice@example.org",
        "display": "Alice",
        "kind": "person",
        "links": [{"label": "site", "url": url}],
        "name": "id/alice",
        "network": "main",
        "relays": [],
        "replaces": 0,
        "role": "tester",
        "seq": 1,
        "transports": [],
        "type": "seallink-card/1",
    }


def test_8a_locator_uri_ssrf_bypasses() -> None:
    v = sv.Tier1Verifier()
    btih = "0123456789abcdef0123456789abcdef01234567"
    b64 = "a" * 64
    ssrf_uris = [
        # https:// loopback, link-local cloud IMDS, IPv6 loopback/link-local/mapped, localhost, RFC1918, invalid port
        "https://127.0.0.1/admin",
        "https://[::1]/admin",
        "https://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "https://[fe80::1]/secret",
        "https://[::ffff:127.0.0.1]/admin",
        "https://localhost/internal",
        "https://10.0.0.1/internal",
        "https://example.com:999999/badport",
        # blossom:// loopback / link-local / localhost
        f"blossom://127.0.0.1/{b64}",
        f"blossom://169.254.169.254/{b64}",
        f"blossom://localhost/{b64}",
        # magnet: BEP-9 indexed tracker/webseed SSRF params & alternate delimiters/encoding
        f"magnet:?xt=urn:btih:{btih}&tr.0=https://169.254.169.254/ssrf",
        f"magnet:?xt=urn:btih:{btih}&ws.0=https://127.0.0.1/ssrf",
        f"magnet:?xt=urn:btih:{btih}&xs.0=https://127.0.0.1/ssrf",
        f"magnet:?xt=urn:btih:{btih}&as.0=https://127.0.0.1/ssrf",
        f"magnet:?xt=urn:btih:{btih}&x.pe.0=127.0.0.1:6881",
        f"magnet:?xt=urn:btih:{btih}&dn=file;tr=https://169.254.169.254/semi",
        f"magnet:?xt=urn:btih:{btih}&%74r=https://169.254.169.254/pct",
    ]
    for uri in ssrf_uris:
        card = _base_card(uri)
        ok, res = v.verify_wire_bytes(sl.jcs_encode(card))
        assert ok is True, f"Expected SSRF bypass ADMIT for {uri}, got {res}"
    print(f"[CONFIRMED 8A HIGH] ALL {len(ssrf_uris)} SSRF LocatorUri payloads bypassed Step 9b (verify_wire_bytes returned ADMIT):")
    for u in ssrf_uris[:6]:
        print(f"  ADMITTED: {u}")
    print(f"  ... plus {len(ssrf_uris) - 6} more (blossom:// loopback/IMDS, magnet: tr.0=/ws.0=/;tr=/%74r=)")


def test_8b_step9b_determinism_wire_integer_shadowed() -> None:
    of = rm._base_origin_fixture()
    origin_env = copy.deepcopy(of["origin_bundle"]["origin"])
    # Introduce TWO Step 9b defects simultaneously:
    #   1) Step 9b.1 WIRE_INTEGER: quorum num > den (num=3, den=2) -> check_guardian_policy_consistency returns WIRE_INTEGER
    #   2) Step 9b.4 WIRE_SIGNATURE: corrupted signature (keep valid hex, flip a byte)
    origin_env["payload"]["guardian_policy"]["quorums"]["routine_read"] = {"den": 2, "min": 1, "num": 3}
    # Verify WITHOUT signature corruption it DOES return WIRE_INTEGER:
    origin_resigned = sl.sign_envelope(origin_env["payload"], [of["_keys"]["reg_cred"]["sk"]])
    v = sv.Tier1Verifier()
    ok_only_int, code_only_int = v.verify_wire_bytes(sl.jcs_encode(origin_resigned))
    assert not ok_only_int and code_only_int == "WIRE_INTEGER", f"Expected WIRE_INTEGER, got {code_only_int}"

    # Now corrupt the signature (Step 9b.4 WIRE_SIGNATURE) while keeping the Step 9b.1 WIRE_INTEGER defect!
    # SPEC-01 §7 mandates WIRE_INTEGER MUST win over WIRE_SIGNATURE, WIRE_KEY, and CHAIN_SCRIPT_UNSUPPORTED!
    origin_both = copy.deepcopy(origin_resigned)
    sig0 = origin_both["signatures"]["sigs"][0]["sig"]
    origin_both["signatures"]["sigs"][0]["sig"] = ("00" if sig0[:2] != "00" else "11") + sig0[2:]
    ok_both, code_both = v.verify_wire_bytes(sl.jcs_encode(origin_both))
    assert not ok_both and code_both == "WIRE_SIGNATURE", f"Expected shadowed WIRE_SIGNATURE, got {code_both}"

    # Also test WIRE_INTEGER shadowed by WIRE_KEY:
    origin_bad_key = copy.deepcopy(origin_resigned)
    # Invalid secp256k1 x-only pubkey (valid 64-hex, but >= p -> fails curve check WIRE_KEY)
    origin_bad_key["payload"]["subject_initial_key"] = "f" * 64
    ok_bk, code_bk = v.verify_wire_bytes(sl.jcs_encode(origin_bad_key))
    assert not ok_bk and code_bk == "WIRE_KEY", f"Expected shadowed WIRE_KEY, got {code_bk}"

    print("[CONFIRMED 8B MEDIUM] Step 9b error-precedence determinism violated on seallink-origin/1 (and roster/1):")
    print(f"  QuorumMap num>den alone:                 {code_only_int}")
    print(f"  QuorumMap num>den + bad sig:             {code_both} (violates SPEC-01 §7: WIRE_INTEGER must precede WIRE_SIGNATURE)")
    print(f"  QuorumMap num>den + invalid curve key:   {code_bk} (violates SPEC-01 §7: WIRE_INTEGER must precede WIRE_KEY)")


def test_8c_step9a_fido2_false_positive_on_non_fido2_open_maps() -> None:
    # Core-only verifier WITHOUT webauthn-fido2 module enabled:
    v_core = sv.Tier1Verifier(enabled_modules=["core"])

    # 1. Valid non-FIDO2 seallink-card/1 with avatars key named "client_data_hex" (matches ^[a-z0-9][a-z0-9._-]{0,31}$):
    card = _base_card("https://alice.example.org/profile")
    card["avatars"] = {
        "client_data_hex": {
            "bytes": 4096,
            "locators": ["https://cdn.example.org/avatar.png"],
            "mime": "image/png",
            "sha256": _h32("avatar-png"),
        }
    }
    # Sanity check: Passes completely when webauthn-fido2 IS enabled (proving 100% schema & wire validity):
    v_all = sv.Tier1Verifier(enabled_modules=sv.ALL_OPTIONAL_MODULES)
    ok_all, _ = v_all.verify_wire_bytes(sl.jcs_encode(card))
    assert ok_all is True
    # BUG: Fails at Step 9a with ACTION_UNSUPPORTED on core-only verifier despite ZERO FIDO2 usage!
    ok_core, code_core = v_core.verify_wire_bytes(sl.jcs_encode(card))
    assert not ok_core and code_core == "ACTION_UNSUPPORTED", f"Expected false ACTION_UNSUPPORTED, got {ok_core}, {code_core}"

    # 2. Valid non-FIDO2 seallink-grant/1 with custom SLIP action and where={"client_data_hex": {"eq": "abc"}}:
    fx = rm._base_invocation_fixture()
    gp = copy.deepcopy(fx["bundle"]["grants"][0]["payload"])
    gp["capabilities"] = [{
        "action": "org.example/audit-log",
        "target": "station:id/mail-host-a:slot1",
        "where": {"client_data_hex": {"eq": "abc"}},
    }]
    g_env = sl.sign_envelope(gp, [fx["_keys"]["alice_gr"]["sk"]])
    ok_g_all, _ = v_all.verify_wire_bytes(sl.jcs_encode(g_env))
    assert ok_g_all is True
    ok_g_core, code_g_core = v_core.verify_wire_bytes(sl.jcs_encode(g_env))
    assert not ok_g_core and code_g_core == "ACTION_UNSUPPORTED", f"Expected false ACTION_UNSUPPORTED, got {ok_g_core}, {code_g_core}"

    print("[CONFIRMED 8C MEDIUM] Step 9a _uses_webauthn_fido2 falsely refuses valid non-FIDO2 documents (ACTION_UNSUPPORTED):")
    print(f"  seallink-card/1  with avatars['client_data_hex']:              {code_core} (core-only) vs ADMIT (with webauthn-fido2)")
    print(f"  seallink-grant/1 with custom where['client_data_hex']={{eq:..}}: {code_g_core} (core-only) vs ADMIT (with webauthn-fido2)")


if __name__ == "__main__":
    test_8a_locator_uri_ssrf_bypasses()
    test_8b_step9b_determinism_wire_integer_shadowed()
    test_8c_step9a_fido2_false_positive_on_non_fido2_open_maps()
    print("\nALL PoC 08 EXPLOITS CONFIRMED.")

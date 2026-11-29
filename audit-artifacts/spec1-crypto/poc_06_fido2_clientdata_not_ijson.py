#!/usr/bin/env python3
"""
F-06 (LOW) — `webauthn-fido2`: the clientDataJSON parser is not the "strict RFC 8259 / I-JSON parser"
SPEC-01 requires: it accepts lone surrogates and Unicode noncharacters, which RFC 7493 (I-JSON) §2.1
forbids ("MUST NOT include code points that identify Surrogates or Noncharacters").

Spec  : spec/SPEC-01-wire-and-crypto.md:84 — "`client_data_json` MUST be valid UTF-8 with NO BOM, parsed
        by a strict RFC 8259 / I-JSON parser ...".
Code  : tools/seallink_ref.py:1308-1329 `_parse_fido2_client_data` — plain `json.loads` with a
        duplicate-key hook and a NaN/Infinity hook; escaped lone surrogates (`"\\ud800"`) and
        noncharacters are returned as ordinary strings.

Consequence: a verifier built on a genuinely strict parser (e.g. Rust `serde_json`, which rejects a
lone-surrogate escape) refuses `WIRE_SIGNATURE` where the reference ADMITs — a signer-controlled
verdict split. (SealLink's own JCS pipeline DOES reject these code points: `WIRE_STRING`.)

Exit code 0 == mismatch reproduced.
"""

from __future__ import annotations

from _common import FIDO2_BASE_CASE, Report, load_case, named_fido2_auth_case, sl

R = Report("F-06  clientDataJSON parser accepts I-JSON-forbidden strings (lone surrogates, noncharacters)")

payload = load_case(FIDO2_BASE_CASE)["inputs"]["challenge"]["payload"]
challenge = sl.base64url_nopad(sl.signing_digest(payload))


def cd(extra: str) -> bytes:
    return ('{"type":"webauthn.get","challenge":"%s","origin":"https://sso.example.org"%s}' % (challenge, extra)).encode("utf-8")


R.section("Tier1Verifier.verify_auth_challenge (named mode) with custom clientDataJSON bytes")
res = named_fido2_auth_case(client_data=cd(""))
R.check("control: plain clientDataJSON -> ADMIT", res == ("ADMIT", None), str(res))
res = named_fido2_auth_case(client_data=cd(',"x":{"a":1,"a":2}'))
R.check("control: nested duplicate member -> REFUSE WIRE_SIGNATURE", res == ("REFUSE", "WIRE_SIGNATURE"), str(res))
res = named_fido2_auth_case(client_data=cd(',"x":"\\ud800"'))
R.check('member value "\\ud800" (lone high surrogate) -> ADMIT (I-JSON: MUST NOT)', res == ("ADMIT", None), str(res))
res = named_fido2_auth_case(client_data=cd(',"\\udfff":1'))
R.check('member NAME "\\udfff" (lone low surrogate) -> ADMIT (I-JSON: MUST NOT)', res == ("ADMIT", None), str(res))
res = named_fido2_auth_case(client_data=cd(',"x":"\\uffff\\ufdd0"'))
R.check("noncharacters U+FFFF / U+FDD0 -> ADMIT (I-JSON: MUST NOT)", res == ("ADMIT", None), str(res))

R.section("For contrast: SealLink's own Restricted-JCS pipeline refuses the same string")
ok, code = sl.jcs_validate(b'{"x":"\\ud800"}')
R.check('jcs_validate({"x":"\\ud800"}) -> WIRE_STRING', (ok, code) == (False, "WIRE_STRING"), f"{ok}, {code}")

R.finish(
    "MISMATCH CONFIRMED — clientDataJSON parser is laxer than the I-JSON profile SPEC-01 mandates.",
    "NOT REPRODUCED — parser rejects surrogates / noncharacters (already fixed?).",
)

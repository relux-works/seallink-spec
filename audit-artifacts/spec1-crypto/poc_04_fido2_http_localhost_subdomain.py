#!/usr/bin/env python3
"""
F-04 (LOW) — `webauthn-fido2`: plaintext `http://<anything>.localhost[:port]` origins are accepted for
`rp_id == "localhost"`, although SPEC-01 permits plaintext HTTP only for the exact host `localhost`.

Spec  : spec/SPEC-01-wire-and-crypto.md:88 — "... (and for `rp_id == "localhost"`,
        `http://localhost[:<1..65535>]` or `https://localhost[:<1..65535>]`). Any other scheme
        (`http://evil.com`, ...) MUST refuse `WIRE_SIGNATURE`."
Code  : tools/seallink_ref.py:1288-1289 strips `http://` whenever `rp_id == "localhost"`, then
        tools/seallink_ref.py:1305 applies the generic `host == rp_id or host.endswith("." + rp_id)`
        suffix rule, so `http://evil.localhost` passes.

Exit code 0 == mismatch reproduced.
"""

from __future__ import annotations

from _common import Report, provisional_fido2_auth_case, sl

R = Report("F-04  http://*.localhost accepted as FIDO2 origin (spec allows http only for exact 'localhost')")

digest = sl.sha256(b"audit-f04")
seed = sl.deterministic_ed25519_seed("audit-f04")
pk = sl.ed25519_pubkey(seed)


def ref_verify(origin: str) -> bool:
    ad = sl.fido2_make_authenticator_data("localhost", flags=0x05)
    cd = sl.fido2_make_client_data(digest, origin)
    sig = sl.ed25519_sign(ad + sl.sha256(cd), seed)
    return sl.fido2_verify_entry("fido2-eddsa", digest, pk, sig, ad.hex(), cd.hex(), "localhost")[0]


R.section("Reference primitive sl.fido2_verify_entry (rp_id = 'localhost')")
R.check("control: http://localhost accepted (spec-permitted)", ref_verify("http://localhost"))
R.check("control: http://localhost:8080 accepted (spec-permitted)", ref_verify("http://localhost:8080"))
R.check("control: http://evil.com refused", not ref_verify("http://evil.com"))
R.check("http://evil.localhost accepted (spec: MUST refuse)", ref_verify("http://evil.localhost"))
R.check("http://evil.localhost:8080 accepted (spec: MUST refuse)", ref_verify("http://evil.localhost:8080"))
R.check("http://a.b.c.localhost:1 accepted (spec: MUST refuse)", ref_verify("http://a.b.c.localhost:1"))

R.section("End-to-end Tier1Verifier.verify_auth_challenge (provisional mode, service_id = 'http://localhost:8080')")
res = provisional_fido2_auth_case(service_id="http://localhost:8080", rp_id="localhost", origin="http://localhost:8080")
R.check("control: origin http://localhost:8080 -> ADMIT", res == ("ADMIT", None), str(res))
res = provisional_fido2_auth_case(service_id="http://localhost:8080", rp_id="localhost", origin="http://evil.localhost:9999")
R.check("origin http://evil.localhost:9999 -> ADMIT (spec: WIRE_SIGNATURE)", res == ("ADMIT", None), str(res))

R.finish(
    "MISMATCH CONFIRMED — plaintext http sub-domains of localhost are accepted.",
    "NOT REPRODUCED — http is restricted to the exact host 'localhost' (already fixed?).",
)

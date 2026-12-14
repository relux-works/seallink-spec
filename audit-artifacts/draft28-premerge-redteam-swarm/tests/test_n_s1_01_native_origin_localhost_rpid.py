"""N-S1-01 -- Badge II -- tier-3 -- native-client FIDO2 origin with rp_id "localhost" refused without the dev flag.

Statement. SPEC-01 §4.1 accepts `rp_id == "localhost"` as a valid `RpIdStr` and lets
`clientData.origin` satisfy EITHER (a) an exact entry of the configured native-client
`allowed_origins` list OR (b) a canonical web origin; the `localhost` restrictions
(exact host, `allow_localhost_fido2` for http) sit inside branch (b), and SPEC-01 §7
preamble only conditions "Localhost WebAuthn origins" on the flag. A native origin
such as `ios:bundle-id:org.seallink.app` is not a localhost origin. The reference
nevertheless refuses ANY assertion whose rp_id is `localhost` unless the dev flag is
set, before it looks at the native allowlist (tools/seallink_ref.py:1627 precedes
:1631). For a correctly signed assertion (public `fido2_sign_entry`) with rp_id
`localhost`, a native origin present in `allowed_origins` and the flag off, the
`fido2_wire_checks` evaluation that speclint performs returns REFUSE/WIRE_SIGNATURE,
whereas a clean-room implementation of branch (a) returns PASS. Fail-closed,
dev-only rp_id, no published vector -> tier-3.

Rulebook: spec/SPEC-01-wire-and-crypto.md:74, :92, :93, :203; vectors/RUNNERS.md:295.
Code: tools/seallink_ref.py:1627 (rp_id `localhost` refused without flag),
tools/seallink_ref.py:1631 (native allowlist checked afterwards),
tools/speclint.py:895 (direct-suite call).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import seallink_ref as sl

SPEC01 = "spec/SPEC-01-wire-and-crypto.md"
h.assert_text(SPEC01, 74, "`rp_id` MUST satisfy `RpIdStr` (`schemas/common.schema.json`: `\"localhost\"` or strict lowercase")
h.assert_text(SPEC01, 92, "*(a) Native-client allowlist only:* an exact entry in an explicitly configured native-client `allowed_origins` list strictly matching an allowlisted native prefix")
h.assert_text(SPEC01, 93, "(and for `rp_id == \"localhost\"`, ONLY exact host `localhost`")
h.assert_text(SPEC01, 203, "Localhost WebAuthn origins require the explicit development flag even over HTTPS.")

NATIVE = "ios:bundle-id:org.seallink.app"
DIGEST = sl.sha256(b"n-s1-01 digest")
PRIV = sl.deterministic_ed25519_seed("n-s1-01")


def row(rp_id, origin, allowed, flag):
    """Evaluate exactly as speclint does for a fido2_wire_checks item (tools/speclint.py:895)."""
    ent = sl.fido2_sign_entry("fido2-eddsa", DIGEST, PRIV, rp_id, origin=origin)
    ok, _ = sl.fido2_verify_entry("fido2-eddsa", DIGEST, ent["pk"], ent["sig"], ent["authenticator_data_hex"],
                                  ent["client_data_hex"], rp_id, allowed_origins=allowed, expected_hosts=None,
                                  allow_http_localhost=flag)
    return "PASS" if ok else "REFUSE"


assert sl.is_valid_rp_id("localhost")
got = row("localhost", NATIVE, [NATIVE], False)
h.check(got == "REFUSE", "DEMONSTRATION",
        f"rp_id=localhost, native origin in allowed_origins, flag=false -> {got}/WIRE_SIGNATURE; SPEC-01:92 branch (a) is satisfied")

# CONTROL: the same native origin passes for a non-localhost rp_id without the flag (published class
# `native-origin-ios-bundle-admit`), passes for localhost with the flag, and an unlisted native origin fails.
h.check(row("auth.example.org", NATIVE, [NATIVE], False) == "PASS", "CONTROL", "rp_id=auth.example.org, same native origin, flag=false -> PASS")
h.check(row("localhost", NATIVE, [NATIVE], True) == "PASS", "CONTROL", "rp_id=localhost, native origin, flag=true -> PASS")
h.check(row("auth.example.org", NATIVE, ["ios:bundle-id:other.app"], False) == "REFUSE", "CONTROL", "native origin not in allowed_origins -> REFUSE")
wire = h.load_json("vectors/wire-jcs-and-hashes.json")
pub = next(fc for fc in wire["fido2_wire_checks"] if fc["id"] == "native-origin-ios-bundle-admit")
ok_pub, _ = sl.fido2_verify_entry(pub["alg"], bytes.fromhex(pub["digest_hex"]), pub["pubkey_hex"], pub["sig_hex"],
                                  pub["authenticator_data_hex"], pub["client_data_hex"], pub["rp_id"],
                                  allowed_origins=pub.get("allowed_origins"), expected_hosts=pub.get("expected_hosts"),
                                  allow_http_localhost=bool(pub.get("allow_localhost_fido2", False)))
h.check(ok_pub is True and pub["expected_valid"] is True, "CONTROL", "published native-origin-ios-bundle-admit -> PASS")
h.done("N-S1-01")

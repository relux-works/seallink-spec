"""H-S1-01 -- Badge II -- tier-3 -- `https://localhost` FIDO2 origin without the dev flag.

Statement. SPEC-01 §4.1 (b) grammatically admits `https://localhost[:port]` for
`rp_id == "localhost"` unconditionally and makes ONLY `http://localhost[:port]`
conditional on `allow_localhost_fido2` ("..., or `http://localhost[...]` **strictly**
when ... `allow_localhost_fido2` is enabled"); RUNNERS §2.0 describes the default
`false` as forbidding `http://localhost` only, and SPEC-03 §5 (8) gates only the
`http://localhost` service_id form. SPEC-01 §7 preamble says the opposite: "Localhost
WebAuthn origins require the explicit development flag even over HTTPS." The
reference follows the §7 sentence, so the same signed assertion is ADMIT with the
flag and REFUSE/WIRE_SIGNATURE without it, both in the `auth_challenge` runner and in
the `fido2_wire_checks` direct suite primitive that speclint evaluates. A clean-room
implementation built from §4.1/RUNNERS/SPEC-03 alone would ADMIT. Tier-3 because no
precedence sentence exists, but the outcome is partially pinned by the published
vector `d25-fix13-l12-auth-challenge-localhost-http-svc-dev-flag-off-refuse`
(https://localhost clientData origin, flag off -> WIRE_SIGNATURE).

Rulebook: spec/SPEC-01-wire-and-crypto.md:93 vs :203; vectors/RUNNERS.md:85;
spec/SPEC-03-identity-and-custody.md:193.
Code: tools/seallink_ref.py:1565 (`_parse_webauthn_origin_tuple` refuses host
`localhost` unless the flag is set), tools/seallink_ref.py:1627 (rp_id `localhost`
refused unless the flag is set), tools/seallink_verifier.py:3166 (wire Step 9b.4
passes `allow_http_localhost`), tools/speclint.py:895 (direct-suite evaluation).
"""
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import harness as h
h.setup()

import copy

import seallink_ref as sl

SPEC01 = "spec/SPEC-01-wire-and-crypto.md"

# Reading A: flag gates only plaintext http://localhost.
h.assert_text(SPEC01, 93, "`https://localhost[:<1..65535>]`, or `http://localhost[:<1..65535>]` **strictly** when the sole canonical non-production local-dev flag `allow_localhost_fido2` is enabled")
h.assert_text("vectors/RUNNERS.md", 85, "forbids `http://localhost[:port]` FIDO2 origins unless explicitly enabled")
h.assert_text("spec/SPEC-03-identity-and-custody.md", 193, "`http://localhost[:port][/path]` strictly when `allow_localhost_fido2` is enabled")
# Reading B: flag required even over HTTPS.
h.assert_text(SPEC01, 203, "Localhost WebAuthn origins require the explicit development flag even over HTTPS.")

CASE = "d25-fix13-l12-auth-challenge-localhost-https-admit"
base = h.find_case(CASE)
assert base["inputs"]["allow_localhost_fido2"] is True and base["inputs"]["service_id"] == "https://localhost"

# 1. Runner level: only the verifier flag changes; the signed bytes are identical.
mut = copy.deepcopy(base)
mut["inputs"]["allow_localhost_fido2"] = False
got_off = h.run_case(mut)
h.check(got_off == ("REFUSE", "WIRE_SIGNATURE"), "DEMONSTRATION",
        f"auth_challenge https://localhost, flag=false -> {got_off} (SPEC-01:93 reading admits; SPEC-01:203 refuses)")

# 2. Direct-suite primitive (exactly the call speclint makes for fido2_wire_checks rows).
wire = h.load_json("vectors/wire-jcs-and-hashes.json")
item = next(fc for fc in wire["fido2_wire_checks"] if fc["id"] == "d25-localhost-https-admit")


def fido2_row(fc):
    ok, _ = sl.fido2_verify_entry(
        fc["alg"], bytes.fromhex(fc["digest_hex"]), fc["pubkey_hex"], fc["sig_hex"],
        fc["authenticator_data_hex"], fc["client_data_hex"], fc["rp_id"],
        allowed_origins=fc.get("allowed_origins"), expected_hosts=fc.get("expected_hosts"),
        allow_http_localhost=bool(fc.get("allow_localhost_fido2", False)),
    )
    return "PASS" if ok else "REFUSE"


item_off = copy.deepcopy(item)
item_off["allow_localhost_fido2"] = False
h.check(fido2_row(item_off) == "REFUSE", "DEMONSTRATION",
        "fido2_wire_checks d25-localhost-https-admit with allow_localhost_fido2=false -> REFUSE/WIRE_SIGNATURE")

# CONTROL: the published variants (flag on) admit, and the partially pinning vector refuses.
h.check(h.run_case(copy.deepcopy(base)) == ("ADMIT", None), "CONTROL", f"{CASE} (flag=true) -> ADMIT")
h.check(fido2_row(item) == "PASS", "CONTROL", "fido2_wire_checks d25-localhost-https-admit (flag=true) -> PASS")
pin = h.find_case("d25-fix13-l12-auth-challenge-localhost-http-svc-dev-flag-off-refuse")
h.check(h.run_case(pin) == ("REFUSE", "WIRE_SIGNATURE"), "CONTROL",
        "published partial pin (https://localhost clientData, flag=false) -> REFUSE/WIRE_SIGNATURE")
h.done("H-S1-01")

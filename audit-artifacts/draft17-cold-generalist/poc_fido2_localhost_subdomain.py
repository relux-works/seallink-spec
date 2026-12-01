#!/usr/bin/env python3
"""PoC (sub-audit A, re-verified by the lead auditor) (rule-level, not hash-level): SPEC-01:88 says for rp_id == "localhost" ONLY exact host `localhost` is a
valid clientData.origin ("forbidding subdomains like http://evil.localhost"). Reference code
tools/seallink_ref.py:1457-1484 (_fido2_origin_matches_rp_id) accepts https://evil.localhost when no
expected_hosts is supplied -- which is exactly how the wire Step 9b.4 pass calls it
(tools/seallink_verifier.py:1812 verify_envelope_signatures(obj, allowed_origins=...) with no expected_hosts)."""
import hashlib, sys
ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[2])
sys.path.insert(0, f"{ROOT}/tools")
import seallink_ref as sl  # code side only (signing helper + verifier under test)

def prose_origin_ok(origin, rp_id):  # SPEC-01 §4.1 rule 3(b), localhost clause
    for scheme in ("https://", "http://"):
        if origin.startswith(scheme):
            host = origin[len(scheme):].split(":")[0]
            if rp_id == "localhost":
                return host == "localhost"
            return scheme == "https://" and (host == rp_id or host.endswith("." + rp_id))
    return False

digest = hashlib.sha256(b"seallink-poc").digest()
seed = hashlib.sha256(b"poc-ed25519-seed").digest()
for origin in ("https://localhost", "https://evil.localhost", "http://evil.localhost"):
    e = sl.fido2_sign_entry("fido2-eddsa", digest, seed, "localhost", origin=origin, flags=0x05)
    code_ok, _ = sl.fido2_verify_entry("fido2-eddsa", digest, e["pk"], e["sig"], e["authenticator_data_hex"],
                                       e["client_data_hex"], "localhost")  # expected_hosts=None (wire step)
    print(f"{origin:26s} prose={'accept' if prose_origin_ok(origin, 'localhost') else 'REJECT':6s}  code={'accept' if code_ok else 'REJECT'}")

_e = sl.fido2_sign_entry("fido2-eddsa", digest, seed, "localhost", origin="https://evil.localhost", flags=0x05)
_ok, _ = sl.fido2_verify_entry("fido2-eddsa", digest, _e["pk"], _e["sig"], _e["authenticator_data_hex"], _e["client_data_hex"], "localhost")
if _ok and not prose_origin_ok("https://evil.localhost", "localhost"):
    print("\nCONFIRMED: wire-level FIDO2 check accepts a localhost subdomain origin that SPEC-01:88 forbids.")
    sys.exit(1)
print("not reproduced")

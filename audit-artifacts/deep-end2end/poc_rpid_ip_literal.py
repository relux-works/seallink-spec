#!/usr/bin/env python3
"""PoC — RpIdStr / is_valid_rp_id accept IPv4 literals (and impossible ones) despite the "strict RFC-1035" contract.

schemas/common.schema.json#/$defs/RpIdStr says "Strict RFC-1035 lowercase multi-label WebAuthn/CTAP2 Relying Party ID";
seallink_ref.py RP_ID_RE (:711) and the schema pattern accept all-numeric labels, so "127.0.0.1", "10.0.0.1" and even
"999.999.999.999" validate, and _fido2_origin_matches_rp_id pairs them with "https://<ip>".  WebAuthn clients refuse
IP-address RP IDs (a valid domain excludes IP addresses), so such entries can only be produced by non-browser CTAP
paths; RFC 1035/3696 also forbid all-numeric TLDs.  Carried over from draft.15 D15-M1 ('/', '_' and 'a..b' were fixed).

usage: python3 -I poc_rpid_ip_literal.py <seallink-spec checkout>
"""
import sys

ROOT = sys.argv[1]
sys.path.insert(0, ROOT + "/tools")
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

bad = ["1.2.3.4", "127.0.0.1", "10.0.0.1", "999.999.999.999", "0.0"]
hits = 0
for rp in bad:
    s = sv.validate_against_schema("schemas/common.schema.json#/$defs/RpIdStr", rp)
    ok = sl.is_valid_rp_id(rp)
    om = sl._fido2_origin_matches_rp_id("https://" + rp, rp)
    hits += (s is None and ok)
    print(f"rp_id={rp:<16} schema={'PASS' if s is None else s:<11} is_valid_rp_id={ok!s:<5} origin https://{rp} accepted={om}")
print(f"\nRESULT: {'CONFIRMED' if hits == len(bad) else 'NOT REPRODUCED'} — {hits}/{len(bad)} IP-literal / all-numeric RP IDs accepted")

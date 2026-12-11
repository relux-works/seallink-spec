#!/usr/bin/env python3
"""X-03 — FIDO2 auth-challenge with expected_rp_id unconfigured: apex rp_id for a sub-host service_id (expected Class III).

Spec: SPEC-01:74 ("when expected_rp_id is unconfigured on seallink-auth-challenge/1 or seallink-auth-upgrade/1, a sig_rp_id
that does not exact-match the parsed ASCII hostname of service_id MUST fail closed AUTH_CHALLENGE_INVALID") and
SPEC-03:186 step (8) (same exact-host rule; the svc_h.endswith("."+sig_rp_id) clause only derives expected_hosts AFTER
the RP binding passed). Both rules sit in the same numbered step, so a spec-literal verifier runs both.
Code: tools/seallink_verifier.py:5846-5857 (`eff_exp_rp` else `_rp_id_matches_service` = exact host, :346-351);
auth-upgrade uses the same pair at :6071-6081.

Driven end-to-end through verify_auth_challenge with freshly signed nameless (provisional) fido2-eddsa challenges
reusing the chain/journal of published vector d19-mc1-svc-origin-port-65535-exact-admit.
"""
from __future__ import annotations

import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _util as U  # noqa: E402

H, sl = U.H, U.sl
R = H.Result("X-03")
BASE = H.case("d19-mc1-svc-origin-port-65535-exact-admit")
R.check("base published vector admits", H.run(BASE), ("ADMIT", None))
SEED = sl.deterministic_ed25519_seed("x03-provisional-passkey")


def challenge(service_id: str, rp_id: str, origin: str, *, expected_rp_id: str | None = None, tag: str) -> tuple:
    c = copy.deepcopy(BASE)
    inp = c["inputs"]
    p = copy.deepcopy(inp["challenge"]["payload"])
    nonce = U.rm._h32(tag)
    p.update({"service_id": service_id, "rp_id": rp_id, "nonce": nonce, "auth_pubkey": sl.ed25519_pubkey(SEED)})
    inp["challenge"] = sl.sign_envelope(p, [SEED], alg="fido2-eddsa", rp_id=rp_id, origin=origin)
    rec = dict(next(iter(inp["journal"]["auth_nonces"].values())))
    rec["service_id"] = service_id
    inp["journal"]["auth_nonces"] = {nonce: rec}
    inp["service_id"] = service_id
    if expected_rp_id is not None:
        inp["expected_rp_id"] = expected_rp_id
    return H.run(c)


SVC, ORIG = "https://login.example.com", "https://login.example.com"
R.check("ATTACK apex rp_id=example.com for sub-host service, expected_rp_id unset",
        challenge(SVC, "example.com", ORIG, tag="x03-a"), ("REFUSE", "AUTH_CHALLENGE_INVALID"))
R.check("CTRL exact-host rp_id=login.example.com, expected_rp_id unset",
        challenge(SVC, "login.example.com", ORIG, tag="x03-b"), ("ADMIT", None))
R.check("CTRL apex rp_id=example.com with explicit local expected_rp_id=example.com",
        challenge(SVC, "example.com", ORIG, expected_rp_id="example.com", tag="x03-c"), ("ADMIT", None))
R.check("CTRL multi-label public suffix rp_id=co.uk-style apex refused",
        challenge("https://bank.example.co.uk", "example.co.uk", "https://bank.example.co.uk", tag="x03-d"), ("REFUSE", "AUTH_CHALLENGE_INVALID"))

R.finish("CLASS III VERIFIED NO EXPLOIT")

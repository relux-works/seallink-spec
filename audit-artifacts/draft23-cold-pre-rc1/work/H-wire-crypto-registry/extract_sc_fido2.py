#!/usr/bin/env python3
"""Parse vectors/security-conformance.json ONCE; dump (a) every webauthn-fido2-tagged case and (b) every case of any
module that carries a FIDO2 construct (SPEC-01 Step 9a list) into logs/sc_fido2_cases.json for later analysis.
Clean-room: reads only vectors/*.json. Run from the repo root with the venv python."""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, LOGDIR, write_json

FIDO_ALGS = {"fido2-es256", "fido2-eddsa"}
OPAQUE = ("claims", "claim_commitments", "identity_commitments", "params", "arguments", "where", "avatars")


def has_fido(x):
    if isinstance(x, dict):
        for k, v in x.items():
            if k in ("alg", "auth_alg", "expected_provisional_auth_alg") and v in FIDO_ALGS:
                return True
            if k in ("presence", "min_presence") and v in ("up", "uv"):
                return True
            if k in ("authenticator_data_hex", "client_data_hex"):
                return True
            if has_fido(v):
                return True
    elif isinstance(x, list):
        return any(has_fido(v) for v in x)
    elif isinstance(x, str) and ("fido2-e" in x or "authenticator_data_hex" in x or "client_data_hex" in x):
        return True
    return False


with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    d = json.load(f)
cases = d["cases"]
fido_tag = [c for c in cases if c.get("module") == "webauthn-fido2"]
fido_any = [c for c in cases if c.get("module") != "webauthn-fido2" and has_fido(c.get("inputs"))]
print("total cases", len(cases), "webauthn-fido2 tagged", len(fido_tag), "other-module cases with FIDO2 constructs", len(fido_any))
print("tagged runners", collections.Counter(c["runner"] for c in fido_tag))
print("other-module FIDO2 cases:", collections.Counter((c["module"], c["runner"], c["expected_verdict"], c["expected_refusal"]) for c in fido_any))
write_json(os.path.join(LOGDIR, "sc_fido2_cases.json"), {"tagged": fido_tag, "other": fido_any})

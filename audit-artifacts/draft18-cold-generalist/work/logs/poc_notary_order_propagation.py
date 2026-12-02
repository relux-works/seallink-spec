#!/usr/bin/env python3
"""PoC (domain: notary acts, SPEC-05 §5 item 3): the mandated deterministic verification order
and the parent-grant error-propagation set differ between prose and the reference verifier.

Prose (SPEC-05 §5 item 3): 1 wire/chain -> 2 anchor + depth (CHAIN_DEPTH_INSUFFICIENT) / 0x14 ->
3 issuer + 0x0b -> 4 journal closure + seal -> 5 parent-grant binding (NOTARY_REQUIRED), where
"non-revocation/non-log/non-seal errors collapse to NOTARY_REQUIRED, while CRED_REVOKED_FOR_CAUSE,
LOG_COMPROMISED, LOG_ENTRY_REVOKED, CRED_ISSUER_CLOSED, SEAL_SPENT, CHAIN_*, and JOURNAL_* propagate verbatim".
Reference: allowed_notaries / expected_notary_name / expected_child_binding (step 5) are checked
BEFORE the anchor (step 2) and journal closure (step 4); the grant path propagates SEAL_UNAVAILABLE
(not in the prose list) and collapses CHAIN_* / JOURNAL_* (which the prose propagates).
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys


def _repo_root() -> str:
    d = os.path.abspath(os.path.dirname(__file__))
    while d != "/":
        if os.path.isfile(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        d = os.path.dirname(d)
    raise SystemExit("repo root not found")


REPO = _repo_root()
sys.path.insert(0, os.path.join(REPO, "tools"))
import build_security_suite as bss  # noqa: E402


def main() -> int:
    ok = True
    spec = open(os.path.join(REPO, "spec/SPEC-05-contracts-and-credentials.md"), encoding="utf-8").read()
    m = re.search(r"while `CRED_REVOKED_FOR_CAUSE`, `LOG_COMPROMISED`, `LOG_ENTRY_REVOKED`, `CRED_ISSUER_CLOSED`, `SEAL_SPENT`, `CHAIN_\*`, and `JOURNAL_\*` propagate verbatim", spec)
    print(f"[spec] SPEC-05 line {spec[:m.start()].count(chr(10)) + 1 if m else -1}: prose propagation set incl. CHAIN_* and JOURNAL_*: {bool(m)}")
    ok &= bool(m)
    src = open(os.path.join(REPO, "tools/seallink_verifier.py"), encoding="utf-8").read()
    tup = re.search(r'n_res\.refusal_code if n_res\.refusal_code in \(([^)]*)\) else "NOTARY_REQUIRED"', src)
    code_set = set(re.findall(r'"([A-Z_]+)"', tup.group(1))) if tup else set()
    print(f"[code] tools/seallink_verifier.py:{src[:tup.start()].count(chr(10)) + 1 if tup else -1} grant-path propagation set: {sorted(code_set)}")
    prose_named = {"CRED_REVOKED_FOR_CAUSE", "LOG_COMPROMISED", "LOG_ENTRY_REVOKED", "CRED_ISSUER_CLOSED", "SEAL_SPENT"}
    print(f"       code-only: {sorted(code_set - prose_named)}; prose families missing from code: CHAIN_*={not any(c.startswith('CHAIN_') for c in code_set)}, JOURNAL_*={not any(c.startswith('JOURNAL_') for c in code_set)}")
    ok &= "SEAL_UNAVAILABLE" in code_set and not any(c.startswith("CHAIN_") for c in code_set)
    vec = json.load(open(os.path.join(REPO, "vectors/security-conformance.json"), encoding="utf-8"))
    base = {c["id"]: c for c in vec["cases"]}["d7-na-disallowed-notary-refuse"]
    two = copy.deepcopy(base)
    two["inputs"]["operator_min_depth"] = 10 ** 6
    got_two = bss.execute_security_case(two, require_jsonschema=False)
    only_depth = copy.deepcopy(two)
    only_depth["inputs"].pop("allowed_notaries")
    got_depth = bss.execute_security_case(only_depth, require_jsonschema=False)
    print(f"[run] anchor depth insufficient ONLY (step 2 defect)                      -> {got_depth}")
    print(f"[run] anchor depth insufficient + notary not in allowed_notaries (step 5) -> {got_two}  "
          f"(prose order + 'CHAIN_* propagate verbatim' => ('REFUSE', 'CHAIN_DEPTH_INSUFFICIENT'))")
    ok &= got_depth == ("REFUSE", "CHAIN_DEPTH_INSUFFICIENT") and got_two == ("REFUSE", "NOTARY_REQUIRED")
    import inspect
    import seallink_verifier as sv
    lt = re.search(r"spend with `0x05` committing `typed_digest\(seallink-credential-withdrawal/1\)` writes durable closure `CRED_REVOKED_FOR_CAUSE` strictly after confirming the seal creation and matching `ScriptPolicy`; mismatched withdrawal doc refuses `CHAIN_FRAME_INVALID`", spec)
    na_params = list(inspect.signature(sv.Tier1Verifier.verify_notary_act).parameters)
    cr_params = list(inspect.signature(sv.Tier1Verifier.verify_credential).parameters)
    print(f"[spec] SPEC-05 line {spec[:lt.start()].count(chr(10)) + 1 if lt else -1}: notary 0x05 'mismatched withdrawal doc refuses CHAIN_FRAME_INVALID': {bool(lt)}")
    print(f"[code] verify_notary_act accepts a withdrawal doc: {'withdrawal_doc' in na_params} (verify_credential: {'withdrawal_doc' in cr_params}) "
          f"-> a mismatched 0x05 doc can never refuse CHAIN_FRAME_INVALID; the reference always closes CRED_REVOKED_FOR_CAUSE")
    ok &= bool(lt) and "withdrawal_doc" not in na_params and "withdrawal_doc" in cr_params
    if ok:
        print("CONFIRMED: verify_notary_act checks the step-5 parent binding before steps 2-4, the grant path's propagation set "
              "(adds SEAL_UNAVAILABLE, collapses CHAIN_*/JOURNAL_*) contradicts SPEC-05 §5 item 3, and the notary 0x05 withdrawal-doc check is unimplemented")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

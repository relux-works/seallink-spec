#!/usr/bin/env python3
"""PoC W-05: SPEC-01 §4.1 rule 1 says that for auth-challenge/auth-upgrade without
expected_rp_id the rp_id is bound against "the parsed ASCII hostname of service_id" and
that "an unconfigured or mismatched expected_rp_id MUST fail closed WIRE_SIGNATURE".
SPEC-03 §5 (exact host OR registrable suffix, AUTH_CHALLENGE_INVALID), the reference and
four conformance vectors implement something else - including one ADMIT that the
SPEC-01 text refuses.
Run from repo root: python3 audit-artifacts/draft18-cold-generalist/work/wire/poc_fido2_rpid_binding.py
"""
import json
import sys
sys.dont_write_bytecode = True  # never write .pyc outside the work dir
from pathlib import Path

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as bss  # noqa: E402

s01 = (ROOT / "spec/SPEC-01-wire-and-crypto.md").read_text(encoding="utf-8")
s03 = (ROOT / "spec/SPEC-03-identity-and-custody.md").read_text(encoding="utf-8")
r1 = "or for `auth-challenge`/`auth-upgrade` without `expected_rp_id`, the parsed ASCII hostname of `service_id`). An unconfigured or mismatched `expected_rp_id` MUST fail closed **`WIRE_SIGNATURE`**."
assert r1 in s01
assert "(exact host or registrable suffix, rejecting bare TLDs, `?`, `#`, `@`, and invalid ports with `AUTH_CHALLENGE_INVALID`)" in s03
print("[SPEC-01 §4.1 rule 1] rp_id bound against hostname(service_id); mismatched expected_rp_id -> WIRE_SIGNATURE")
print("[SPEC-03 §5 item 1 ] rp_id == expected_rp_id, else exact host OR registrable suffix of service_id; mismatch -> AUTH_CHALLENGE_INVALID")

suite = json.loads((ROOT / "vectors/security-conformance.json").read_text(encoding="utf-8"))
ids = [
    "d16-b04-fido2-expected-rp-id-mismatch-refuse",
    "d15-hw-auth-challenge-fido2-rpid-service-mismatch-refuse",
    "d15-hw-auth-upgrade-fido2-bad-rpid-refuse",
    "d16-bnd-rpid-service-port-65535-admit",
]
contradictions = 0
for cid in ids:
    c = next(x for x in suite["cases"] if x["id"] == cid)
    inp = c["inputs"]
    env = inp.get("challenge") or inp.get("upgrade")
    rp = env["payload"]["rp_id"]
    svc = inp.get("service_id") or inp.get("expected_service_id") or env["payload"].get("service_id")
    exp_rp = inp.get("expected_rp_id")
    host = svc.split("://")[-1].split("/")[0].split(":")[0]
    binding = exp_rp if exp_rp is not None else host
    spec01 = ("ADMIT", None) if rp == binding else ("REFUSE", "WIRE_SIGNATURE")
    got = bss.execute_security_case(c)
    want = (c["expected_verdict"], c["expected_refusal"])
    flag = "CONTRADICTS SPEC-01" if spec01 != want else "consistent"
    contradictions += spec01 != want
    print(f"  {cid}: rp_id={rp} expected_rp_id={exp_rp} service_id={svc} | vector={want} reference={got} | SPEC-01 rule 1 => {spec01}  [{flag}]")

if contradictions >= 3:
    print(f"CONFIRMED: SPEC-01 §4.1 rule 1 contradicts SPEC-03 §5, the reference and {contradictions} conformance vectors (refusal code AUTH_CHALLENGE_INVALID vs WIRE_SIGNATURE, and registrable-suffix rp_id ADMIT vs hostname-equality REFUSE)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)

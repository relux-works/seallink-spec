#!/usr/bin/env python3
"""
IDENTITY-06 (draft.20) — negative identity vectors that no longer reach the defect they are named for.
After D20-FIX-12 (mandatory trust_root_pin with device_proof) four device-path statement vectors that omit
`trust_root_pin` refuse at the new missing-pin gate, before the 1-of-1 / privileged-kind / ceiling checks they were
written for; `d13-h6-owner-command-missing-owner-manifest-refuse` refuses at the target_executor gate (no
`expected_target_executor`) before the `sets.devices` check it is named for. A verifier that omits the named check
still passes each vector. Evidence: the source line of verify_statement / verify_owner_command that returns the refusal
(sys.settrace), as published and with the missing local inputs supplied.
"""
import argparse
import copy
import json
import os
import sys


def _find_repo() -> str:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return os.path.abspath(a.repo)
    d = os.path.dirname(os.path.abspath(__file__))
    while True:
        if os.path.exists(os.path.join(d, "tools", "seallink_verifier.py")):
            return d
        nd = os.path.dirname(d)
        if nd == d:
            raise SystemExit("repo root not found")
        d = nd


REPO = _find_repo()
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(REPO, "tools"))
import seallink_verifier as sv  # noqa: E402
import build_security_suite as bss  # noqa: E402

VF = sv.__file__
SRC = open(VF, encoding="utf-8").read().splitlines()


def refusal_line(case, fn):
    hit = {}

    def tr(frame, event, arg):
        if frame.f_code.co_filename == VF and frame.f_code.co_name == fn:
            def loc(f, e, a):
                if e == "return" and isinstance(a, sv.VerifierResult) and a.verdict == "REFUSE" and "ln" not in hit:
                    hit["ln"] = f.f_lineno
                return loc
            return loc
        return None
    sys.settrace(tr)
    try:
        got = bss.execute_security_case(copy.deepcopy(case))
    finally:
        sys.settrace(None)
    ln = hit.get("ln")
    return got, ln, (SRC[ln - 2].strip()[:95] if ln else "")


cases = {c["id"]: c for c in json.load(open(os.path.join(REPO, "vectors", "security-conformance.json")))["cases"]}
gate = [i + 1 for i, l in enumerate(SRC) if "if device_proof is not None and trust_root_pin is None:" in l][0]
masked = 0
for vid in ("d13-c2-statement-device-multisig-refuse", "d14-b06-statement-privileged-root-rotate-device-refuse",
            "d14-b06-statement-config-section-l1-ceiling-refuse", "d19-mc6-stmt-device-1of2-multisig-refuse"):
    v = cases[vid]
    g1, l1, s1 = refusal_line(v, "verify_statement")
    c = copy.deepcopy(v)
    c["inputs"]["trust_root_pin"] = copy.deepcopy(v["inputs"]["statement"]["payload"]["issuer"])
    g2, l2, s2 = refusal_line(c, "verify_statement")
    print(f"  {vid}\n     published -> {g1} at verify_statement:{l1} ({s1})\n     + trust_root_pin -> {g2} at :{l2} ({s2})")
    if l1 == gate + 1 and l2 != l1:
        masked += 1
v = cases["d13-h6-owner-command-missing-owner-manifest-refuse"]
g1, l1, s1 = refusal_line(v, "verify_owner_command")
c = copy.deepcopy(v)
p = c["inputs"]["command"]["payload"]
nrec, _ = sv.Tier1Verifier().resolve_name(p["owner"], sv.ChainView(copy.deepcopy(c["inputs"]["chain"])))
c["inputs"].update(expected_target_executor=p["target_executor"], journal={"journal_id": "ab" * 32},
                   trust_root_pin={"name": p["owner"], "owner_policy": nrec["owner_policy"], "registration": nrec["registration"]})
g2, l2, s2 = refusal_line(c, "verify_owner_command")
print(f"  d13-h6-owner-command-missing-owner-manifest-refuse\n     published -> {g1} at verify_owner_command:{l1} ({s1})\n"
      f"     + expected_target_executor/journal/trust_root_pin -> {g2} at :{l2} ({s2})")
if l2 != l1:
    masked += 1
if masked == 5:
    print("CONFIRMED: 5 published negative identity vectors refuse at an earlier gate (missing trust_root_pin / missing expected_target_executor) "
          "and never exercise the check they are named for")
    sys.exit(0)
print(f"NOT REPRODUCED: only {masked}/5 vectors are masked")
sys.exit(1)

#!/usr/bin/env python3
"""PoC (SL-ARCH-010 consistency, domain docs): mechanical check of three textual contradictions
between normative artifacts and their projections/ADRs in the 0x14 / Gatekeeper domain.

  (a) README.md spec table: "4-Mode `log-fraud/1`"  vs  SPEC-05 §6 / log.schema.json / object-types
      registry / ADR-026 / SPEC-00: 3 modes (schema fraud_mode enum has exactly 3 consts).
  (b) PROFILE-artifact-v1 §4: "the closed 3-key universe `act:`, `rel:`, `target:`"  vs  SPEC-05 §6.3
      "closed v1.0 4-key universe" and schemas/log.schema.json DenialKeyStr (act|rel|cred|target).
  (c) ADR-028 Decision 2: Gatekeeper "returns verdict = "inconclusive" when quorum is unmet"  vs
      PROFILE-artifact §2.4 (ARTIFACT_POLICY_DENIED) and vectors (quorum unmet -> ARTIFACT_POLICY_DENIED;
      "inconclusive" is only a per-claim notary verdict).
"""
from __future__ import annotations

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


def rd(p: str) -> str:
    return open(os.path.join(REPO, p), encoding="utf-8").read()


def line_of(text: str, needle: str) -> int:
    for i, ln in enumerate(text.splitlines(), 1):
        if needle in ln:
            return i
    return -1


def main() -> int:
    ok = True
    readme, spec05, spec00, prof = rd("README.md"), rd("spec/SPEC-05-contracts-and-credentials.md"), rd("spec/SPEC-00-architecture.md"), rd("profiles/PROFILE-artifact-v1.md")
    adr26 = rd("decisions/ADR-026-0x14-logs-three-mode-fraud-and-transitive-rbf-state-id.md")
    adr28 = rd("decisions/ADR-028-content-agnostic-releases-fsverity-and-gatekeeper-veto.md")
    logs = json.loads(rd("schemas/log.schema.json"))
    ot = json.loads(rd("registry/object-types.json"))
    # (a)
    modes = [b["properties"]["fraud_mode"]["const"] for b in logs["$defs"]["LogFraudProof"]["oneOf"]]
    fraud_desc = next(t["description"] for t in ot["types"] if t["type"] == "seallink-log-fraud/1")
    a_readme = "4-Mode `log-fraud/1`" in readme
    a_norm = ("3-Mode Fraud Proofs" in spec05 and "3 discriminated modes" in spec05 and "3-mode" in fraud_desc
              and "3-Mode" in logs["title"] and "3-Mode" in adr26 and "3-mode seal-chain-authenticated" in spec00 and len(modes) == 3)
    print(f"(a) README.md:{line_of(readme, '4-Mode `log-fraud/1`')} says '4-Mode log-fraud/1': {a_readme}")
    print(f"    SPEC-05:{line_of(spec05, '3-Mode Fraud Proofs')}/{line_of(spec05, '3 discriminated modes')}, SPEC-00:{line_of(spec00, '3-mode seal-chain')}, "
          f"schema title + fraud_mode consts {modes}, registry description, ADR-026 all say 3: {a_norm}")
    ok &= a_readme and a_norm
    # (b)
    dk_pat = logs["$defs"]["DenialKeyStr"]["pattern"]
    b_prof = "closed 3-key universe `act:<act_id>|*`, `rel:<release_id>|*`, and `target:<target_id>|*`" in prof
    b_spec = "closed v1.0 4-key universe" in spec05 and "cred:<object_id(credential.payload)>|*" in spec05
    b_schema = re.fullmatch(dk_pat, "cred:" + "a" * 64 + "|*") is not None
    print(f"(b) PROFILE-artifact:{line_of(prof, 'closed 3-key universe')} 'closed 3-key universe act/rel/target': {b_prof}")
    print(f"    SPEC-05:{line_of(spec05, 'closed v1.0 4-key universe')} 'closed v1.0 4-key universe' incl. cred: {b_spec}; schema DenialKeyStr {dk_pat!r} accepts cred: {b_schema}")
    ok &= b_prof and b_spec and b_schema
    # (c)
    c_adr = 'returns `verdict = "inconclusive"` when quorum is unmet' in adr28
    c_prof = "an all-`\"inconclusive\"` notarization MUST NOT satisfy `quorum_m`; `ARTIFACT_POLICY_DENIED` otherwise" in prof
    vec = json.loads(rd("vectors/security-conformance.json"))
    quorum_vecs = [c["id"] for c in vec["cases"] if c["runner"] == "artifact_ticket" and "quorum" in (c.get("note") or "").lower()
                   and c["expected_verdict"] == "REFUSE" and c["expected_refusal"] == "ARTIFACT_POLICY_DENIED"]
    print(f"(c) ADR-028:{line_of(adr28, 'when quorum is unmet')} Gatekeeper 'returns verdict = inconclusive when quorum is unmet': {c_adr}")
    print(f"    PROFILE-artifact:{line_of(prof, 'MUST NOT satisfy `quorum_m`')} quorum unmet -> ARTIFACT_POLICY_DENIED: {c_prof}; vectors pinning it: {quorum_vecs}")
    ok &= c_adr and c_prof and len(quorum_vecs) > 0
    if ok:
        print("CONFIRMED: README (4-Mode log-fraud), PROFILE-artifact §4 (closed 3-key universe) and ADR-028 (inconclusive verdict on unmet quorum) "
              "contradict the normative SPEC-05/schema/registry/profile/vectors (SL-ARCH-010)")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""PC-18 (= S3-H23): first refusal for a disposer/arbiter shared x-coordinate --
CHAIN_SCRIPT_UNSUPPORTED (SPEC-01 §7 Step 9b.6 order) vs the promised ORIGIN_UNVERIFIED.

Class: II (refusal-code determinism; two normative statements disagree and no vector pins it)
Severity: LOW (both readings refuse; only the code differs)

Claim
-----
SPEC-04:96 unifies "all `disposer_pk`/`arbiter_pk`/`challenger_pk` key-overlap refusals to
**`ORIGIN_UNVERIFIED`**" (also SPEC-04:73 and SPEC-01:262 Step 10, incl. its first bullet for
`name_recovery`).  But SPEC-01:205 says "return the first failure" and Step 9b.6 (SPEC-01:258)
refuses CHAIN_SCRIPT_UNSUPPORTED for "pairwise distinct 32-byte x-coordinates across all keys within
the same `ScriptPolicy`".  A correct origin MUST carry `roster_seal.script_policy` =
both_of_2(disposer_pk, arbiter_pk) (and recovery_seal = both_of_2 for name_recovery), so a
disposer/arbiter pair `02||X` / `03||X` always trips Step 9b.6 first.
Observed (origin re-signed by the trusted issuer of pinned vector
d21-fix22-guardianship-challenger-disposer-overlap-origin-unverified):
  * guardian_policy disposer 02X / arbiter 03X, roster_seal = both_of_2 -> CHAIN_SCRIPT_UNSUPPORTED
  * name_recovery disposer 02X / arbiter 03X, recovery_seal = both_of_2 -> CHAIN_SCRIPT_UNSUPPORTED
Controls (same pipeline): the same guardian overlap with a roster_seal that does not embed both keys
-> ORIGIN_UNVERIFIED; the pinned challenger/disposer overlap -> ORIGIN_UNVERIFIED.  So the code for
one and the same key overlap depends on an unrelated seal field, and no vector pins the
disposer/arbiter case (only challenger/disposer is pinned).

Spec anchors
  spec/SPEC-01-wire-and-crypto.md:205 (first failure), :258 (Step 9b.6), :262 (Step 10 ORIGIN_UNVERIFIED)
  spec/SPEC-04-origin-and-guardianship.md:73, :96 ("unifying all ... key-overlap refusals to ORIGIN_UNVERIFIED")
Code anchors
  tools/seallink_verifier.py:709-734  (_collect_curve_key_errors: compile failure -> bad_script)
  tools/seallink_verifier.py:3444-3445 (Step 9b.6 `if bad_script: return CHAIN_SCRIPT_UNSUPPORTED` before Step 10 at :3459-3493)
  tools/seallink_ref.py:3895-3898      (check_guardian_policy_consistency: overlap -> ORIGIN_UNVERIFIED)

Proposed minimal fix
  Either run the Step-10 disposer/arbiter/challenger x-coordinate checks before Step 9b.6 for
  seallink-origin/1 and seallink-guardian-roster/1, or change SPEC-04:73/:96 and SPEC-01:262 to say
  the both_of_2 seal refuses CHAIN_SCRIPT_UNSUPPORTED first; then pin one vector each.
"""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

ID = "PC-18"
CASE_ID = "d21-fix22-guardianship-challenger-disposer-overlap-origin-unverified"


def wire(env: dict) -> tuple:
    return bss.execute_security_case({"runner": "raw_wire", "module": "core",
                                      "inputs": {"object": env, "expected_type": "seallink-origin/1"}})


def main() -> int:
    if not sv.jsonschema_available():
        print(f"RESULT: NOT-REPRODUCED {ID}")
        return 1
    doc = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text(encoding="utf-8"))
    base = next(c for c in doc["cases"] if c["id"] == CASE_ID)
    issuer_sk = sl.deterministic_privkey("matrix:o-reg-cred")
    op0 = copy.deepcopy(base["inputs"]["origin_bundle"]["origin"]["payload"])
    assert op0["issuer"]["role_policy"]["pks"] == [sl.xonly_pubkey(issuer_sk)]
    x = sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-pc18:x"))[2:]
    d_pk, a_pk = "02" + x, "03" + x
    chal = sl.compressed_pubkey(sl.deterministic_privkey("audit-s3-pc18:chal"))
    both = {"kind": "branch", "template": "both_of_2", "keys": sl.canonical_branch_pair(d_pk, a_pk)}
    ok = True

    # Guardian-policy overlap, correct roster_seal = both_of_2(disposer, arbiter)
    op = copy.deepcopy(op0)
    gp = op["guardian_policy"]
    gp.update(disposer_pk=d_pk, arbiter_pk=a_pk, challenger_pk=chal)
    gp["roster_seal"]["script_policy"] = both
    r1 = wire(sl.sign_envelope(op, [issuer_sk]))
    print(f"[defect ] guardian_policy disposer=02X arbiter=03X, roster_seal=both_of_2 -> {r1}  (SPEC-04:96 promises ORIGIN_UNVERIFIED)")
    ok &= r1 == ("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")

    # name_recovery overlap with the mandated recovery_seal = both_of_2(disposer, arbiter)
    op = copy.deepcopy(op0)
    op["guardian_policy"]["challenger_pk"] = chal
    nr = op["name_recovery"]
    nr.update(disposer_pk=d_pk, arbiter_pk=a_pk)
    nr["recovery_seal"]["script_policy"] = both
    r2 = wire(sl.sign_envelope(op, [issuer_sk]))
    print(f"[defect ] name_recovery disposer=02X arbiter=03X, recovery_seal=both_of_2 -> {r2}  (SPEC-01:262 bullet 1 promises ORIGIN_UNVERIFIED)")
    ok &= r2 == ("REFUSE", "CHAIN_SCRIPT_UNSUPPORTED")

    # Control: same guardian overlap but roster_seal does not embed both keys -> Step 10 code
    op = copy.deepcopy(op0)
    gp = op["guardian_policy"]
    gp.update(disposer_pk=d_pk, arbiter_pk=a_pk, challenger_pk=chal)
    gp["roster_seal"]["script_policy"] = {"kind": "key", "pk": chal}
    r3 = wire(sl.sign_envelope(op, [issuer_sk]))
    print(f"[control] same overlap, roster_seal=single key -> {r3}")
    ok &= r3 == ("REFUSE", "ORIGIN_UNVERIFIED")

    # Control: the pinned challenger/disposer overlap vector
    r4 = bss.execute_security_case(copy.deepcopy(base))
    print(f"[control] pinned {CASE_ID} -> {r4} (expected {base['expected_refusal']})")
    ok &= r4 == ("REFUSE", "ORIGIN_UNVERIFIED")

    if ok:
        print("One key overlap yields CHAIN_SCRIPT_UNSUPPORTED or ORIGIN_UNVERIFIED depending on an unrelated seal policy.")
        print(f"RESULT: CONFIRMED {ID}")
        return 0
    print(f"RESULT: NOT-REPRODUCED {ID}")
    return 1


if __name__ == "__main__":
    sys.exit(main())

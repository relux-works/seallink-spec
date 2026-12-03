#!/usr/bin/env python3
"""DOCS PoC: a defective `0x0c` recovery TARGET - "burn recovery_seal, keep B_k" (SPEC-04 §2.2 + ADR-021) or
"promote, then refuse ORIGIN_BINDING_INVALID" (SPEC-04 §6 + reference + vector)?

Claim
-----
Two normative paragraphs of the same release (plus the ADR that records the decision) give opposite custody outcomes
for a `dual_party_delayed` recovery whose on-chain `T_rec` is well-formed but whose target registration is
defective (e.g. `OP_NAME_FIRSTUPDATE` not self-funded / missing `link.origin`):

  (1) spec/SPEC-04-origin-and-guardianship.md:62 (§2.2 item 3): the target FIRSTUPDATE "MUST be self-funded ... AND
      MUST commit link.origin (refusing ORIGIN_BINDING_INVALID on `binding_seal` or **burning recovery on
      `recovery_seal`** if absent, non-self-funded, or mismatched)".
      decisions/ADR-021-...md:36: "Any malformed `0x0c` (Profile W failure, missing continuation,
      `FIRSTUPDATE > h_r`, invalid preimage ...) burns only `recovery_seal` (`recovery_burned = True`) while keeping
      active binding `B_k` alive".
  (2) spec/SPEC-04-origin-and-guardianship.md:208 (§6): "`recovery_burned` triggers **strictly** from confirmed
      on-chain `T_rec` defects: Witness Profile `W` failure, missing/invalid `0x0c` frame, or count of ...
      continuation outputs `!= 1`" and "presenting or withholding any off-chain name-binding JSON NEVER ... triggers
      `recovery_burned`"; :212 "ORIGIN_BINDING_INVALID if the presented active `B_k` JSON violates ...
      `h_firstupdate <= h_rec`, `firstupdate_self_funded == true`, script, or `link.origin == origin_id`";
      :225 after the delay "`B_k` permanently superseded".

Under (1) the old binding B_k keeps admitting and recovery is dead forever; under (2) B_k is superseded and the
origin has NO admissible binding until a further 0x0c.  The reference and the published vector
`d17-b02-recovery-firstupdate-non-self-funded-burns` (its id still says "burns") implement (2).

Scenario: run that published case, the same chain with the candidate JSON withheld, a historical sweep, and - for
contrast - a published case where recovery really is burned (`branch-recovery-bad-0x0c-tx`).
"""
import argparse
import copy
import json
import pathlib
import re
import sys


def find_root(start: pathlib.Path) -> pathlib.Path:
    p = start.resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
args = ap.parse_args()
ROOT = pathlib.Path(args.repo).resolve() if args.repo else find_root(pathlib.Path(__file__).parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
import build_security_suite as sec  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def cite(rel: str, pat: str, before: int = 60, after: int = 200) -> bool:
    hit = False
    for n, line in enumerate((ROOT / rel).read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(pat, line)
        if m:
            print(f"  {rel}:{n}: ...{line[max(0, m.start() - before):m.end() + after]}...")
            hit = True
    return hit


S4 = "spec/SPEC-04-origin-and-guardianship.md"
ADR = "decisions/ADR-021-80-byte-self-describing-0x13-and-0x0c-recovery.md"
print("== Side (1): defective target burns recovery, B_k stays alive")
h1 = cite(S4, r"or burning recovery on `recovery_seal` if absent, non-self-funded, or mismatched", before=330, after=10)
h2 = cite(ADR, r"`FIRSTUPDATE > h_r`, invalid preimage", before=90, after=250)
print("== Side (2): burn only on on-chain T_rec defects; defective target => ORIGIN_BINDING_INVALID after promotion")
h3 = cite(S4, r"`recovery_burned` triggers \*\*strictly\*\* from confirmed on-chain `T_rec` defects", before=10, after=170)
h4 = cite(S4, r"`ORIGIN_BINDING_INVALID` if the presented active `B_k` JSON violates", before=10, after=170)
h5 = cite(S4, r"`B_k` permanently superseded", before=250, after=5)

suite = {c["id"]: c for c in json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))["cases"]}
case = suite["d17-b02-recovery-firstupdate-non-self-funded-burns"]
print(f"\n== Published vector {case['id']}")
print(f"   note: {case['note']}")
got = sec.execute_security_case(case)
print(f"   oracle verdict with candidate B_2 presented : {got}   (expected {(case['expected_verdict'], case['expected_refusal'])})")
withheld = copy.deepcopy(case)
withheld["inputs"]["origin_bundle"].pop("recovery_bindings")
got_w = sec.execute_security_case(withheld)
print(f"   same chain, only the OLD binding B_1 presented: {got_w}   <- B_1 is NOT 'kept alive'")

inp = case["inputs"]
v = sv.Tier1Verifier(trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins"))
chain = sv.ChainView(inp["chain"])
tip = inp["chain"]["tip_height"]
print("   historical sweep (at_height -> refusal, recovery_burned):")
sweep = []
for h in range(tip - 400, tip + 1, 100):
    st, err = v.verify_origin_and_status(inp["origin_bundle"], chain, at_height=h)
    burned = None if not isinstance(st, dict) else st.get("recovery_burned")
    sweep.append((h, err, burned))
    print(f"      h={h}: refusal={err} recovery_burned={burned}")

burn = suite["branch-recovery-bad-0x0c-tx"]
got_b = sec.execute_security_case(burn)
print(f"\n== Contrast: a real on-chain T_rec defect ({burn['id']}): {got_b}, expect_recovery_burned="
      f"{burn['inputs'].get('expect_recovery_burned')}  <- this is what 'burn + keep B_k' looks like")

ok = (h1 and h2 and h3 and h4 and h5 and got == ("REFUSE", "ORIGIN_BINDING_INVALID") and got_w[0] == "REFUSE"
      and got_b == ("ADMIT_WARD", None) and burn["inputs"].get("expect_recovery_burned") is True
      and sweep[-1][1] == "ORIGIN_BINDING_INVALID")
if ok:
    print("CONFIRMED: SPEC-04 §2.2(3) and ADR-021 say a defective recovery target burns recovery_seal and preserves B_k, "
          "while SPEC-04 §6, the reference and vector d17-b02-recovery-firstupdate-non-self-funded-burns promote the "
          "recovery and then refuse ORIGIN_BINDING_INVALID with B_k superseded (opposite custody outcomes)")
    sys.exit(0)
print("NOT REPRODUCED")
sys.exit(1)

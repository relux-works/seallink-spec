#!/usr/bin/env python3
"""Port of draft.19 seed docs/poc_recovery_target_defect_burn_vs_promote.py to the draft.20 tree.
draft.19 claim: SPEC-04 §2.2(3) + ADR-021 said a defective 0x0c *target* burns recovery_seal and keeps B_k, while
SPEC-04 §6, the reference and vector d17-b02-...-burns promoted and then refused ORIGIN_BINDING_INVALID.
draft.20 (D20-DEC-8) introduced `aborted_rec_invalid`. This port checks that prose (§2.2, §6), ADR-021, the renamed
vectors and the reference now agree: defective target => aborted_rec_invalid, B_k preserved (ADMIT), no burn;
structural T_rec defect => recovery_burned, B_k preserved.
Exit 0 + CONFIRMED if the draft.19 contradiction still reproduces; exit 1 + NOT REPRODUCED if fixed.
"""
from __future__ import annotations

import argparse
import glob
import json
import sys
from pathlib import Path


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("repo root not found; pass --repo")


ap = argparse.ArgumentParser(); ap.add_argument("--repo"); a = ap.parse_args()
R = Path(a.repo).resolve() if a.repo else find_repo(Path(__file__).resolve().parent)
sys.dont_write_bytecode = True
sys.path.insert(0, str(R / "tools"))
import build_security_suite as sec  # noqa: E402
import seallink_verifier as sv  # noqa: E402

s04 = (R / "spec/SPEC-04-origin-and-guardianship.md").read_text(encoding="utf-8")
adr21 = Path(glob.glob(str(R / "decisions/ADR-021-*.md"))[0]).read_text(encoding="utf-8")
prose_22 = "transitioning deterministically to **`aborted_rec_invalid`** preserving active `B_k` alive on `recovery_seal` — NEVER burning `recovery_seal` for a target-registration defect!" in s04
prose_6 = "the automaton transitions deterministically to **`aborted_rec_invalid`** — **preserving active binding `B_k` alive**" in s04
adr_ok = "**`aborted_rec_invalid`** — **preserving active binding `B_k` alive**" in adr21
old_burn_text = "or burning recovery on `recovery_seal` if absent, non-self-funded, or mismatched" in s04
print(f"SPEC-04 §2.2 aborted_rec_invalid text: {prose_22}; SPEC-04 §6 text: {prose_6}; ADR-021 text: {adr_ok}; old 'burning recovery' text present: {old_burn_text}")
cases = {c["id"]: c for c in json.loads((R / "vectors/security-conformance.json").read_text(encoding="utf-8"))["cases"]}
print(f"old vector id d17-b02-recovery-firstupdate-non-self-funded-burns present: {'d17-b02-recovery-firstupdate-non-self-funded-burns' in cases}")
ok = True
for cid, want_burn in (("d17-b02-recovery-firstupdate-non-self-funded-aborted-admit", False),
                       ("d14-b10-0x0c-candidate-firstupdate-after-hr-aborted-admit", False),
                       ("d20-dec8-0x0c-aborted-rec-invalid-preserves-b1-and-allows-later-0x0c-admit", False),
                       ("branch-recovery-bad-0x0c-tx", True)):
    c = cases[cid]
    got = sec.execute_security_case(c)
    inp = c["inputs"]
    st, err = sv.Tier1Verifier(trusted_origin_issuer_pins=inp.get("trusted_origin_issuer_pins")).verify_origin_and_status(inp["origin_bundle"], sv.ChainView(inp["chain"]))
    burned = st.get("recovery_burned") if isinstance(st, dict) else None
    print(f"  {cid}: reference {got} (expects {(c['expected_verdict'], c.get('expected_refusal'))}); recovery_burned={burned}")
    ok = ok and got == (c["expected_verdict"], c.get("expected_refusal")) and got[0].startswith("ADMIT") and burned is want_burn
if prose_22 and prose_6 and adr_ok and not old_burn_text and ok:
    print("NOT REPRODUCED: prose (SPEC-04 §2.2 + §6), ADR-021, the renamed vectors and the reference now agree — defective 0x0c target => "
          "aborted_rec_invalid with B_k preserved (no burn); structural T_rec defect => recovery_burned with B_k preserved")
    sys.exit(1)
print("CONFIRMED: the draft.19 burn-vs-promote contradiction still reproduces")
sys.exit(0)

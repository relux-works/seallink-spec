#!/usr/bin/env python3
"""PoC GUARD-04 — ward non-autonomy (`forbid_ward = true` -> `WARD_AUTONOMOUS_FORBIDDEN`) is pinned by the published
conformance corpus at only 2 of the 17 entrypoints where the prose mandates it.  An implementation that never refuses
a ward at the other 15 gates passes every published case — so the rc1 "independent Go + Rust implementations pass the
vectors" gate can be green while wards act autonomously as role issuers, guardians, named recipients, login subjects,
device owners, session holders and migration/federation peers.

Claim
-----
The reference enforces the gate correctly.  The defect is in the oracle: in the reference verifier the keyword
`forbid_ward=True` appears at 17 call sites; replacing it by `forbid_ward=False` at the 15 sites listed below — all at
once — changes the verdict of ZERO of the 2405 `vectors/security-conformance.json` cases and ZERO of the 90
`vectors/refusal-coverage-matrix.json` cases.  (The project's own `--vectors-only` mutation audit, CHANGELOG.md:7,
mutates returns/codes/comparisons/boolean operators, not keyword arguments, so it cannot see this.)
`--per-site` additionally flips each site individually (about 30 s per site) and reports the killing case ids.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:35   "Every domain entrypoint resolving a named actor (`resolve_actor(pin)`)
  MUST unconditionally enforce the origin/rebind/end/ward gate"
- spec/SPEC-04-origin-and-guardianship.md:86   "Only an `autonomous` actor MAY hold a guardianship slot."
- spec/SPEC-04-origin-and-guardianship.md:104  approving guardian passes the gate "(`forbid_ward = true` ...)"
- spec/SPEC-04-origin-and-guardianship.md:130  incoming guardian: "universal origin/end/ward gate on the incoming guardian"
- spec/SPEC-06-grants-and-delegation.md:24,145 named recipient: "`forbid_ward = true` -> `WARD_AUTONOMOUS_FORBIDDEN`"
- spec/SPEC-03-identity-and-custody.md:179,190 auth-challenge named mode / owner-command & device statements
- spec/SPEC-07-services-and-portability.md:36,40,70  migration source+dest executors, federation named recipient
- decisions/ADR-019-guardianship-in-core-and-one-way-capacity.md:28  "`forbid_ward = True` on autonomous actions, named
  recipients, guardians, and role issuers"
- CONFORMANCE.md / CHANGELOG.md:7  vectors are the cross-implementation oracle ("honest `--vectors-only`" audit, rc1 gate)
- tools/seallink_verifier.py  call sites enumerated at run time (lines printed below)

Scenario
--------
1. Enumerate every `forbid_ward=True` (or the `set_kind != "certs"` variant) keyword in `tools/seallink_verifier.py`.
2. Exec a mutated copy of the module body IN MEMORY (nothing is written) with the 15 unpinned sites set to False.
3. Run every published security-conformance case (`build_security_suite.execute_security_case`) and every refusal
   matrix case (`build_refusal_matrix.execute_matrix_case`) and compare with the published expected results.
4. Control: flip one of the 2 pinned sites and show that the corpus does notice.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time


def _repo_root(start: str) -> str:
    cur = os.path.abspath(start)
    while True:
        if os.path.exists(os.path.join(cur, "tools", "seallink_verifier.py")):
            return cur
        nxt = os.path.dirname(cur)
        if nxt == cur:
            raise SystemExit("repo root not found")
        cur = nxt


ap = argparse.ArgumentParser()
ap.add_argument("--repo", default=None)
ap.add_argument("--per-site", action="store_true", help="also flip every site individually (~30 s per site)")
args = ap.parse_args()
ROOT = args.repo or _repo_root(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_verifier as sv  # noqa: E402

VPATH = os.path.join(ROOT, "tools", "seallink_verifier.py")
SRC = open(VPATH).read()
LINES = SRC.split("\n")
PAT = re.compile(r'forbid_ward=(True|\(set_kind != "certs"\))')
sites = [i for i, ln in enumerate(LINES) if PAT.search(ln) and not ln.lstrip().startswith("#")]


def enclosing(i: int) -> str:
    for j in range(i, -1, -1):
        m = re.match(r"    def (\w+)\(", LINES[j])
        if m:
            return m.group(1)
    return "?"


sec_cases = json.load(open(os.path.join(ROOT, "vectors", "security-conformance.json")))["cases"]
mx_cases = json.load(open(os.path.join(ROOT, "vectors", "refusal-coverage-matrix.json")))["cases"]


def load(flip: set[int]) -> None:
    ml = list(LINES)
    for i in flip:
        ml[i] = PAT.sub("forbid_ward=False", ml[i])
    exec(compile("\n".join(ml), VPATH, "exec"), sv.__dict__)  # in-memory only


def run_corpus() -> list[str]:
    changed = []
    for c in sec_cases:
        try:
            got = bss.execute_security_case(c)
        except Exception as exc:  # a crash would also count as a detected difference
            got = ("EXC", type(exc).__name__)
        if got != (c["expected_verdict"], c.get("expected_refusal")):
            changed.append(c["id"])
    for c in mx_cases:
        try:
            got_m = rm.execute_matrix_case(c)
        except Exception as exc:
            got_m = "EXC:" + type(exc).__name__
        if got_m != c.get("expected_refusal"):
            changed.append("matrix:" + str(c.get("id")))
    return changed


# Sites the corpus DOES pin (found with --per-site): the autonomous-party branch of verify_assent and the
# non-guardian branch of verify_statement.
PINNED_FUNCS = {"verify_assent", "verify_statement"}
pinned = [i for i in sites if enclosing(i) in PINNED_FUNCS]
unpinned = [i for i in sites if enclosing(i) not in PINNED_FUNCS]

print(f"published corpus : {len(sec_cases)} security-conformance cases + {len(mx_cases)} refusal-matrix cases")
print(f"forbid_ward=True call sites in tools/seallink_verifier.py: {len(sites)}")
for i in sites:
    print(f"   line {i + 1:5d}  {enclosing(i):34s} {'(pinned by vectors)' if i in pinned else ''}")

t0 = time.time()
load(set())
base = run_corpus()
print(f"\nbaseline (unmodified reference)           : {len(base)} deviating cases   [{time.time() - t0:.0f} s]")

t0 = time.time()
load(set(unpinned))
all_off = run_corpus()
print(f"ward gate REMOVED at {len(unpinned)} sites simultaneously : {len(all_off)} deviating cases   [{time.time() - t0:.0f} s]")

t0 = time.time()
load({pinned[0]})
ctrl = run_corpus()
print(f"control: gate removed at line {pinned[0] + 1} ({enclosing(pinned[0])}) : {len(ctrl)} deviating case(s) {ctrl[:3]}   [{time.time() - t0:.0f} s]")

per_site_ok = True
if args.per_site:
    print("\nper-site single flips:")
    for i in sites:
        load({i})
        ch = run_corpus()
        print(f"   line {i + 1:5d}  {enclosing(i):34s} killed by {len(ch)} case(s) {ch[:3]}")
        if (i in unpinned) != (len(ch) == 0):
            per_site_ok = False

load(set())  # restore the pristine module body
ok = len(sites) == 17 and len(unpinned) == 15 and not base and not all_off and len(ctrl) >= 1 and per_site_ok
print()
if ok:
    print(f"CONFIRMED: removing the ward gate (forbid_ward) at {len(unpinned)} of {len(sites)} verifier entrypoints changes 0 of "
          f"{len(sec_cases) + len(mx_cases)} published conformance verdicts — ward non-autonomy is not pinned by the vectors there")
    sys.exit(0)
print("NOT REPRODUCED: the published corpus detects removal of the ward gate at the listed sites")
sys.exit(1)

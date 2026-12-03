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
once — changes the verdict of ZERO of the 2405 `vectors/security-conformance.json` cases, ZERO of the 90
`vectors/refusal-coverage-matrix.json` cases and ZERO of the 27 checks of `trace-01..04`.  (The project's own `--vectors-only` mutation audit, CHANGELOG.md:7,
mutates returns/codes/comparisons/boolean operators, not keyword arguments, so it cannot see this.)
`--per-site` additionally flips each site individually (about 30 s per site) and reports the killing case ids.

The same holds for the draft.19 overlapping-roster machinery (D19-DEC-3B): replacing the monotonic
`eff_h(R+1) = max(eff_h(R), h_roster + delay)` by the naive `h_roster + delay`, using that naive value as the `0x0d`
floor on `new_vacant` outputs, and snapshotting revision R at `eval_h` instead of `eff_h(R+1)` — all three at once —
also changes ZERO published verdicts.  Two independent implementations can therefore disagree on the effective roster
(which guardians/quorum are live) for the same confirmed chain and both pass conformance.

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:161  "`eff_h(R + 1) = max(eff_h(R), h_roster(R + 1) + effective_delay_blocks(R + 1))`"
  and "verifiers MUST trace Revision `R`'s slots strictly up to `eff_h(R + 1)` (NOT `eval_h`)"
- spec/SPEC-04-origin-and-guardianship.md:94   "(`h_app >= eff_h(R)`, else `GUARDIAN_INACTIVE`)"  vs  :122
  "`h_app >= h_roster + effective_delay_blocks` MUST hold" (two different formulas for the same floor)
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
3. Run every published security-conformance case (`build_security_suite.execute_security_case`), every refusal
   matrix case (`build_refusal_matrix.execute_matrix_case`) and the four traces (`speclint.execute_traces_and_matrix`)
   and compare with the published expected results.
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
import speclint  # noqa: E402  (only its trace executor is called; nothing is written)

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
TRACES = {
    n: json.load(open(os.path.join(ROOT, "vectors", n)))
    for n in ("trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
              "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json")
}


ROSTER_MUTANTS = {
    # SPEC-04 §3.5(4): eff_h(R+1) = max(eff_h(R), h_roster(R+1) + effective_delay_blocks(R+1))   -> naive h + delay
    "drop monotonic max() in eff_h(R+1)": (
        '            roster_eff_h = max(prev_roster_eff_h, h_rtx_ro + rp["effective_delay_blocks"])',
        '            roster_eff_h = h_rtx_ro + rp["effective_delay_blocks"]',
    ),
    # SPEC-04 §3.2(3): 0x0d on a new_vacant output needs h_app >= eff_h(R)                       -> h_roster + delay
    "0x0d floor h_roster+delay instead of eff_h(R)": (
        '                            "min_appoint_height": roster_eff_h,',
        '                            "min_appoint_height": h_rtx_ro + rp["effective_delay_blocks"],',
    ),
    # SPEC-04 §3.5(4): "MUST trace Revision R's slots strictly up to eff_h(R + 1) (NOT eval_h)"  -> eval_h
    "snapshot revision R at eval_h instead of eff_h(R+1)": (
        "prev_slot_states[snum] = trace_slot(snum, slot_states[snum], active_roster, max_h=roster_eff_h)",
        "prev_slot_states[snum] = trace_slot(snum, slot_states[snum], active_roster, max_h=eval_h)",
    ),
}


def load(flip: set[int], text_mutants: tuple[str, ...] = ()) -> None:
    ml = list(LINES)
    for i in flip:
        ml[i] = PAT.sub("forbid_ward=False", ml[i])
    body = "\n".join(ml)
    for name in text_mutants:
        old, new = ROSTER_MUTANTS[name]
        assert body.count(old) == 1, f"reference drifted: {name}"
        body = body.replace(old, new)
    exec(compile(body, VPATH, "exec"), sv.__dict__)  # in-memory only, nothing is written


def run_corpus(runners: set[str] | None = None) -> list[str]:
    changed = []
    for c in sec_cases:
        if runners is not None and c["runner"] not in runners:
            continue
        try:
            got = bss.execute_security_case(c)
        except Exception as exc:  # a crash would also count as a detected difference
            got = ("EXC", type(exc).__name__)
        if got != (c["expected_verdict"], c.get("expected_refusal")):
            changed.append(c["id"])
    if runners is None:
        for c in mx_cases:
            try:
                got_m = rm.execute_matrix_case(c)
            except Exception as exc:
                got_m = "EXC:" + type(exc).__name__
            if got_m != c.get("expected_refusal"):
                changed.append("matrix:" + str(c.get("id")))
        # the four sequential traces (trace-01..04), executed by the repo's own speclint trace runner
        t_errs: list[str] = []
        speclint.execute_traces_and_matrix(TRACES, set(), True, t_errs)
        changed.extend(e for e in t_errs if e.startswith("trace-"))
    return changed


# Sites the corpus DOES pin (found with --per-site): the autonomous-party branch of verify_assent and the
# non-guardian branch of verify_statement.
PINNED_FUNCS = {"verify_assent", "verify_statement"}
pinned = [i for i in sites if enclosing(i) in PINNED_FUNCS]
unpinned = [i for i in sites if enclosing(i) not in PINNED_FUNCS]

print(f"published corpus : {len(sec_cases)} security-conformance cases + {len(mx_cases)} refusal-matrix cases + trace-01..04")
print(f"forbid_ward=True call sites in tools/seallink_verifier.py: {len(sites)}")
for i in sites:
    print(f"   line {i + 1:5d}  {enclosing(i):34s} {'(pinned by vectors)' if i in pinned else ''}")

t0 = time.time()
load(set(unpinned))
ward_off = run_corpus()
print(f"\n[1] ward gate REMOVED at {len(unpinned)} sites simultaneously            : {len(ward_off)} deviating cases   [{time.time() - t0:.0f} s]")

t0 = time.time()
load(set(), tuple(ROSTER_MUTANTS))
roster_off = run_corpus()
print(f"[2] overlapping-roster rules replaced by naive ones ({len(ROSTER_MUTANTS)} mutants) : {len(roster_off)} deviating cases   [{time.time() - t0:.0f} s]")
for name in ROSTER_MUTANTS:
    print(f"      - {name}")

t0 = time.time()
load(set(pinned))
ctrl = run_corpus({"assent", "statement"})
print(f"[3] control: gate removed at the {len(pinned)} pinned sites (assent/statement runners only): {len(ctrl)} deviating case(s) {ctrl[:3]}   [{time.time() - t0:.0f} s]")

per_site_ok = True
if args.per_site:
    print("\nper-site single flips (full corpus each):")
    for i in sites:
        load({i})
        ch = run_corpus()
        print(f"   line {i + 1:5d}  {enclosing(i):34s} killed by {len(ch)} case(s) {ch[:3]}")
        if (i in unpinned) != (len(ch) == 0):
            per_site_ok = False
    for name in ROSTER_MUTANTS:
        load(set(), (name,))
        ch = run_corpus()
        print(f"   roster mutant '{name}': killed by {len(ch)} case(s) {ch[:3]}")
        if ch:
            per_site_ok = False

load(set())  # restore the pristine module body
ok = len(sites) == 17 and len(unpinned) == 15 and not ward_off and not roster_off and len(ctrl) >= 2 and per_site_ok
print()
if ok:
    print(f"CONFIRMED: removing the ward gate (forbid_ward) at {len(unpinned)} of {len(sites)} verifier entrypoints, or replacing the "
          f"overlapping-0x0f roster rules by naive ones, changes 0 of {len(sec_cases) + len(mx_cases)} published conformance verdicts (and 0 of the trace-01..04 checks)")
    sys.exit(0)
print("NOT REPRODUCED: the published corpus detects the listed semantic changes")
sys.exit(1)

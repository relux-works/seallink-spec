#!/usr/bin/env python3
"""PoC GUARD-04 — four families of normative guardianship MUSTs are NOT pinned by the published conformance corpus:
an implementation that gets them wrong passes all 2405 security-conformance cases, all 90 refusal-matrix cases and all
27 trace-01..04 checks.  The rc1 "independent Go + Rust implementations pass the vectors" gate can therefore be green
while quorum arithmetic, event-class fail-closure, ward non-autonomy and overlapping-roster ordering are wrong.

Claim (the reference itself is correct — the defect is in the oracle)
---------------------------------------------------------------------
[1] WARD GATE.  `forbid_ward=True` appears at 17 verifier call sites; replacing it by `False` at 15 of them — all at
    once — changes ZERO published verdicts.  Only `verify_assent` (autonomous named party) and `verify_statement`
    (non-guardian branch) are pinned.  Unpinned: role issuers (`verify_issuer_role_at_height`: origin/guardian/roster/
    capacity/end/credential/notary/release issuers), set entries, auth-challenge, auth-upgrade, owner-command, the
    INCOMING guardian, the APPROVING guardian, termination by a named party, named grant recipients, member-class
    operators, `executor_ref` providers, bearer sessions, migration source/destination executors, federation recipients.
[2] QUORUM FORMULA (SL-ORIG-005).  `required(E) = max(min, ceil(num * revision_size / den))` replaced by
    `floor(num * revision_size / den)` with `min` ignored — ZERO verdicts change (every published ward uses 1-of-1 /
    2-of-2 style quorums where ceil == floor and `min` never binds).
[3] EVENT CLASS (SL-ORIG-004).  Unknown/custom actions treated fail-OPEN, `delegate` not raising `custody_change`, and
    `seallink-assent/1` with `target_type = seallink-migration/1` downgraded to `contract_assent` — ZERO verdicts change.
[4] OVERLAPPING ROSTERS (D19-DEC-3B).  Monotonic `eff_h(R+1) = max(eff_h(R), h_roster + delay)` replaced by naive
    `h_roster + delay`, that naive value used as the `0x0d` floor on `new_vacant`, and revision R snapshotted at `eval_h`
    instead of `eff_h(R+1)` — ZERO verdicts change.
(The project's `--vectors-only` mutation audit mutates returns/codes/comparisons/boolean operators only; keyword
arguments, `max()`/ceil arithmetic and fail-closed defaults are outside its 4 modes, and `seallink_ref.py` — where [2]
and [3] live — is acknowledged at 24.1 % vectors-only kill rate, described as "generator/signer/raw-tx/CAuxPow/CBOR
edge sites".)

Normative citations (tag v1.0.0-draft.19)
-----------------------------------------
- spec/SPEC-04-origin-and-guardianship.md:82-85  "required(E) = max(min, ceil(num * revision_size / den))"
- spec/SPEC-04-origin-and-guardianship.md:72     unknown action "MUST fail closed to `contract_assent` — or `custody_change`
  when `delegate` is present — and MUST NEVER downgrade to `routine_read`"; :79 `custody_change` carriers
- spec/SPEC-04-origin-and-guardianship.md:161    "`eff_h(R + 1) = max(eff_h(R), h_roster(R + 1) + effective_delay_blocks(R + 1))`"
  and "MUST trace Revision `R`'s slots strictly up to `eff_h(R + 1)` (NOT `eval_h`)"
- spec/SPEC-04-origin-and-guardianship.md:94     "(`h_app >= eff_h(R)`, else `GUARDIAN_INACTIVE`)"  vs  :122
  "`h_app >= h_roster + effective_delay_blocks` MUST hold" (two different formulas for the same floor)
- spec/SPEC-04-origin-and-guardianship.md:35     "Every domain entrypoint resolving a named actor ... MUST unconditionally
  enforce the origin/rebind/end/ward gate";  :86 "Only an `autonomous` actor MAY hold a guardianship slot";  :104, :130
- spec/SPEC-06-grants-and-delegation.md:24,145   named recipient "`forbid_ward = true` -> `WARD_AUTONOMOUS_FORBIDDEN`"
- spec/SPEC-03-identity-and-custody.md:179,190   auth-challenge named mode / owner-command & device statements
- spec/SPEC-07-services-and-portability.md:36,40,70  migration executors, federation named recipient
- decisions/ADR-019-guardianship-in-core-and-one-way-capacity.md:28
- CHANGELOG.md:7  "honest `--vectors-only`" audit figures (99.2 % verifier / 24.1 % ref);  conformance/floor.json
- tools/seallink_ref.py:3096-3100 (`required_guardian_slots`), 3218-3246 (`derive_guardian_event_class`)
- tools/seallink_verifier.py:7139 (`roster_eff_h = max(...)`), 7146 (`max_h=roster_eff_h`), 7210 (`min_appoint_height`)

Scenario
--------
All changes are applied IN MEMORY (nothing is written): the verifier module body is re-exec'd with the textual
mutants, `seallink_ref` functions are monkeypatched.  Every published security-conformance case
(`build_security_suite.execute_security_case`), refusal-matrix case (`build_refusal_matrix.execute_matrix_case`) and the
four traces (`speclint.execute_traces_and_matrix`) are executed and compared with the published expectations.
Default mode = two full-corpus runs + one control (~65 s).  `--per-site` runs every mutant individually (~10 min).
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
ap.add_argument("--per-site", action="store_true", help="also run every mutant individually (~30 s each)")
args = ap.parse_args()
ROOT = args.repo or _repo_root(os.path.dirname(__file__))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True

import build_refusal_matrix as rm  # noqa: E402
import build_security_suite as bss  # noqa: E402
import seallink_ref as sl  # noqa: E402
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


PINNED_FUNCS = {"verify_assent", "verify_statement"}
pinned = [i for i in sites if enclosing(i) in PINNED_FUNCS]
unpinned = [i for i in sites if enclosing(i) not in PINNED_FUNCS]

# ---- [4] textual verifier mutants (overlapping 0x0f rosters)
ROSTER_MUTANTS = {
    "eff_h(R+1): drop monotonic max()": (
        '            roster_eff_h = max(prev_roster_eff_h, h_rtx_ro + rp["effective_delay_blocks"])',
        '            roster_eff_h = h_rtx_ro + rp["effective_delay_blocks"]',
    ),
    "0x0d floor: h_roster+delay instead of eff_h(R)": (
        '                            "min_appoint_height": roster_eff_h,',
        '                            "min_appoint_height": h_rtx_ro + rp["effective_delay_blocks"],',
    ),
    "snapshot revision R at eval_h instead of eff_h(R+1)": (
        "prev_slot_states[snum] = trace_slot(snum, slot_states[snum], active_roster, max_h=roster_eff_h)",
        "prev_slot_states[snum] = trace_slot(snum, slot_states[snum], active_roster, max_h=eval_h)",
    ),
}

# ---- [2] + [3] seallink_ref monkeypatches
_ORIG = {"required_guardian_slots": sl.required_guardian_slots, "derive_guardian_event_class": sl.derive_guardian_event_class}
_known_actions = sl._action_event_classes


def _req_floor_no_min(quorum, revision_size):          # floor instead of ceil, `min` ignored
    return (quorum["num"] * revision_size) // quorum["den"]


def _derive_fail_open(payload):
    """unknown action ignored (fail-open), `delegate` ignored, assent(migration|guardian) downgraded to contract_assent"""
    if payload.get("type") == "seallink-assent/1":
        return "contract_assent"
    if payload.get("type") == "seallink-grant/1":
        p2 = {k: v for k, v in payload.items() if k != "delegate"}
        known = _known_actions()
        p2["capabilities"] = [c for c in payload.get("capabilities", []) if c.get("action") in known]
        return _ORIG["derive_guardian_event_class"](p2)
    return _ORIG["derive_guardian_event_class"](payload)


REF_MUTANTS = {
    "required(): floor instead of ceil, min ignored": ("required_guardian_slots", _req_floor_no_min),
    "event class: unknown action fail-open, delegate ignored, migration assent downgraded": ("derive_guardian_event_class", _derive_fail_open),
}

sec_cases = json.load(open(os.path.join(ROOT, "vectors", "security-conformance.json")))["cases"]
mx_cases = json.load(open(os.path.join(ROOT, "vectors", "refusal-coverage-matrix.json")))["cases"]
TRACES = {
    n: json.load(open(os.path.join(ROOT, "vectors", n)))
    for n in ("trace-01-mail-offline-revoke.json", "trace-02-guardian-succession-assent.json",
              "trace-03-delegation-pool-single-use.json", "trace-04-agent-guardian-intake.json")
}


def load(flip=(), roster=(), ref=()) -> None:
    ml = list(LINES)
    for i in flip:
        ml[i] = PAT.sub("forbid_ward=False", ml[i])
    body = "\n".join(ml)
    for name in roster:
        old, new = ROSTER_MUTANTS[name]
        assert body.count(old) == 1, f"reference drifted: {name}"
        body = body.replace(old, new)
    exec(compile(body, VPATH, "exec"), sv.__dict__)  # in-memory only, nothing is written
    for attr, fn in _ORIG.items():
        setattr(sl, attr, fn)
    for name in ref:
        attr, fn = REF_MUTANTS[name]
        setattr(sl, attr, fn)


def run_corpus(runners: set[str] | None = None) -> list[str]:
    changed = []
    for c in sec_cases:
        if runners is not None and c["runner"] not in runners:
            continue
        try:
            got = bss.execute_security_case(c)
        except Exception as exc:  # a crash also counts as a detected difference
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
        t_errs: list[str] = []
        speclint.execute_traces_and_matrix(TRACES, set(), True, t_errs)
        changed.extend(e for e in t_errs if e.startswith("trace-"))
    return changed


print(f"published corpus : {len(sec_cases)} security-conformance cases + {len(mx_cases)} refusal-matrix cases + trace-01..04")
print(f"forbid_ward=True call sites in tools/seallink_verifier.py: {len(sites)}")
for i in sites:
    print(f"   line {i + 1:5d}  {enclosing(i):34s} {'(pinned by vectors)' if i in pinned else ''}")

t0 = time.time()
load(flip=unpinned)
run1 = run_corpus()
print(f"\nRUN 1  [1] ward gate REMOVED at {len(unpinned)} sites simultaneously                 : {len(run1)} deviating verdicts   [{time.time() - t0:.0f} s]")

t0 = time.time()
load(roster=tuple(ROSTER_MUTANTS), ref=tuple(REF_MUTANTS))
run2 = run_corpus()
print(f"RUN 2  [2]+[3]+[4] quorum formula, event class and roster-overlap rules all wrong : {len(run2)} deviating verdicts   [{time.time() - t0:.0f} s]")
for name in list(REF_MUTANTS) + list(ROSTER_MUTANTS):
    print(f"          - {name}")

t0 = time.time()
load(flip=pinned)
ctrl = run_corpus({"assent", "statement"})
print(f"CONTROL    gate removed at the {len(pinned)} pinned sites (assent/statement runners only)        : {len(ctrl)} deviating verdicts {ctrl[:2]}   [{time.time() - t0:.0f} s]")

per_ok = True
if args.per_site:
    print("\nindividual mutants (full corpus each):")
    for i in sites:
        load(flip=[i])
        ch = run_corpus()
        print(f"   line {i + 1:5d}  {enclosing(i):34s} killed by {len(ch)} case(s) {ch[:3]}")
        per_ok = per_ok and ((i in unpinned) == (len(ch) == 0))
    for name in ROSTER_MUTANTS:
        load(roster=(name,))
        ch = run_corpus()
        print(f"   {name}: killed by {len(ch)} case(s) {ch[:3]}")
        per_ok = per_ok and not ch
    for name in REF_MUTANTS:
        load(ref=(name,))
        ch = run_corpus()
        print(f"   {name}: killed by {len(ch)} case(s) {ch[:3]}")
        per_ok = per_ok and not ch

load()  # restore the pristine reference
ok = len(sites) == 17 and len(unpinned) == 15 and not run1 and not run2 and len(ctrl) >= 2 and per_ok
print()
if ok:
    print(f"CONFIRMED: with the ward gate removed at {len(unpinned)}/{len(sites)} entrypoints, or with the quorum formula, event-class "
          f"fail-closure and overlapping-roster rules all wrong, 0 of {len(sec_cases) + len(mx_cases)} published conformance verdicts "
          "(and 0 trace-01..04 checks) change")
    sys.exit(0)
print("NOT REPRODUCED: the published corpus detects the listed semantic changes")
sys.exit(1)

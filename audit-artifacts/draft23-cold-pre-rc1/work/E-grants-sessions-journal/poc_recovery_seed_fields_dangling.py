"""E-NEW (draft.23 wording, D23-FIX-14): SPEC-06 §6(5) names JournalSeed fields that the closed seed schema does not have.

SPEC-06:216 "... on deserialization from a seed carrying `recovery_fenced_at` without an explicit
  `recovery_boundary_cleared: true` flag or satisfying `recovery` / `boundary` entry, `recovery_boundary_cleared` defaults
  to `false`"
RUNNERS:91 / schemas/runner-contract.schema.json#/$defs/JournalSeed (closed, additionalProperties: false) define
  `recovery_epoch_cutoff` = {fenced_at, boundary_height, boundary_header_time} and no `recovery_fenced_at` /
  `recovery_boundary_cleared`. Neither text says whether a seed-level `recovery_epoch_cutoff` (no `recovery` entry) arms the
  (4)(3) attended-recovery wait, and whether its own boundary_header_time clears it.
RESULT: CONFIRMED iff the two names are absent from the closed schema (dangling normative reference).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, load_json, S6, R, has


def main():
    quote(S6, 'on deserialization from a seed carrying `recovery_fenced_at` without an explicit `recovery_boundary_cleared: true` flag')
    quote(R, '`recovery_epoch_cutoff` (`{fenced_at, boundary_height, boundary_header_time}`)')
    js = load_json('schemas/runner-contract.schema.json')['$defs']['JournalSeed']
    props = js['properties']
    missing = [k for k in ('recovery_fenced_at', 'recovery_boundary_cleared') if k not in props]
    print(f'  JournalSeed closed (additionalProperties false): {js.get("additionalProperties") is False}; '
          f'defines recovery_epoch_cutoff: {"recovery_epoch_cutoff" in props}; missing names used by SPEC-06:216: {missing}')
    in_runners = [k for k in ('recovery_fenced_at', 'recovery_boundary_cleared') if has(R, k)]
    print(f'  names documented in RUNNERS: {in_runners or "none"}')
    n = 0
    for c in security_cases().values():
        j = c['inputs'].get('journal')
        if isinstance(j, dict) and 'recovery_epoch_cutoff' in j:
            n += 1
    print(f'  vector seeds using recovery_epoch_cutoff: {n} (the seed-level fence semantics are never exercised)')
    finish(bool(missing), f'SPEC-06:216 defines the deserialization default via seed fields {missing} that the closed JournalSeed schema '
                          f'rejects; the schema\'s recovery_epoch_cutoff has no stated effect on the (4)(3) wait and {n} vectors use it')


run(main)

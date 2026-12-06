"""Regression of draft.22 H-5 (slice-E E-02): attended-recovery fence clearing, re-evaluated on draft.23.

draft.23 text (D23-FIX-14):
  SPEC-06:215 (3) "... attended-recovery `boundary` wait satisfied if a `recovery` entry is active (cleared immediately when
      `recovery.boundary_header_time > recovery.fenced_at + 7200`, OR subsequently by a `JournalEntry(kind = "boundary")`
      with `header_time > recovery.fenced_at + 7200`) -> else `JOURNAL_FENCED`"
  SPEC-06:216 (5) same rule, plus "on deserialization from a seed carrying `recovery_fenced_at` without an explicit
      `recovery_boundary_cleared: true` flag or satisfying `recovery` / `boundary` entry, `recovery_boundary_cleared`
      defaults to `false`".
Checks:
  (a) the documented rule (T3) reproduces every vector whose journal holds a `recovery` entry, where the expected outcome
      lies after the continuity step (needs cleared) or is JOURNAL_FENCED (needs not cleared);
  (b) the draft.22 literal reading T1 (boundary entry only) is no longer the text;
  (c) the seed fields named by :216 (`recovery_fenced_at`, `recovery_boundary_cleared`) exist in the closed JournalSeed
      schema (residual editorial check; reported separately, not part of the CONFIRMED condition).
RESULT: CONFIRMED iff the draft.23 text still fails to reproduce any recovery vector (i.e. H-5 NOT fixed).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, load_json

W = 7200


def journals(c):
    i = c['inputs']
    if c['runner'] in ('journal_cas_fence', 'replay_journal_tamper'):
        yield i, (c['expected_verdict'], c['expected_refusal'])
        return
    if isinstance(i.get('journal'), dict):
        if c['runner'] == 'session_lifecycle':
            s0 = [s for s in i['steps'] if s['kind'] == 'session_open'][0]
            yield i['journal'], (s0.get('want_verdict'), s0.get('want_refusal'))
        else:
            yield i['journal'], (c['expected_verdict'], c['expected_refusal'])


def entries(j):
    return j.get('initial_entries') or j.get('entries') or []


def cleared_t3(ents):
    idx = [n for n, e in enumerate(ents) if e.get('kind') == 'recovery']
    r = ents[idx[-1]]['body']
    if r['boundary_header_time'] > r['fenced_at'] + W:
        return True
    return any(e.get('kind') == 'boundary' and e['body'].get('header_time', 0) > r['fenced_at'] + W for e in ents[idx[-1] + 1:])


def main():
    print('Normative text (draft.23):')
    quote(S6, '(cleared immediately when `recovery.boundary_header_time > recovery.fenced_at + 7200`, OR subsequently by a `JournalEntry(kind = "boundary")` with `header_time > recovery.fenced_at + 7200`) -> else `JOURNAL_FENCED`')
    quote(S6, 'If `recovery.boundary_header_time > recovery.fenced_at + 7200`, the attended-recovery wait is already satisfied')
    quote(S6, 'from a seed carrying `recovery_fenced_at` without an explicit `recovery_boundary_cleared: true` flag')
    fails, n = [], 0
    for cid, c in security_cases().items():
        for j, want in journals(c):
            ents = entries(j)
            if not any(e.get('kind') == 'recovery' for e in ents):
                continue
            n += 1
            if c['runner'] == 'replay_journal_tamper' and j.get('require_witness') and 'witness_pos' not in j:
                # SPEC-06:220: missing witness head fails closed JOURNAL_LOST before continuity (3)
                ok = want == ('REFUSE', 'JOURNAL_LOST')
                print(f'  {c["runner"]:21s} {cid}: replay without witness head -> JOURNAL_LOST precedes (3); vector {want} -> {"ok" if ok else "MISMATCH"}')
                if not ok:
                    fails.append(cid)
                continue
            need = want[1] != 'JOURNAL_FENCED'
            got = cleared_t3(ents)
            r = [e['body'] for e in ents if e.get('kind') == 'recovery'][-1]
            print(f'  {c["runner"]:21s} {cid}: bht-fenced_at={r["boundary_header_time"] - r["fenced_at"]} boundary.ht-fenced_at='
                  f'{[e["body"].get("header_time", 0) - r["fenced_at"] for e in ents if e.get("kind") == "boundary"]} -> cleared={got}; '
                  f'vector {want} needs cleared={need} -> {"ok" if got == need else "MISMATCH"}')
            if got != need:
                fails.append(cid)
    seed_props = load_json('schemas/runner-contract.schema.json')['$defs']['JournalSeed']['properties']
    dangling = [k for k in ('recovery_fenced_at', 'recovery_boundary_cleared') if k not in seed_props]
    seeds_with_cutoff = sum(1 for c in security_cases().values() for j, _ in journals(c) if 'recovery_epoch_cutoff' in j)
    print(f'  residual: SPEC-06:216 names seed fields {dangling} that the closed JournalSeed schema does not define '
          f'(it defines `recovery_epoch_cutoff`, used by {seeds_with_cutoff} vector seeds)')
    finish(bool(fails), f'{len(fails)}/{n} recovery vectors not reproduced by the draft.23 rule: {fails}' if fails else
           f'H-5 fixed: the documented draft.23 rule reproduces all {n} recovery vectors (editorial residual: dangling seed fields {dangling})')


run(main)

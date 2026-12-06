"""E-NEW: when does an attended-recovery fence clear?  The text gives two rules, the vectors need a third.

SPEC-06 §6(5): the recovery entry carries boundary_height / boundary_header_time ("the confirmed ledger block satisfying
boundary_header_time > fenced_at + 7200s, cleared once confirmed via JournalEntry(kind = "boundary") — defaulting
recovery_boundary_cleared = false on deserialization whenever recovery_fenced_at is set, enforced inside check_continuity() ->
JOURNAL_FENCED until cleared!").
SPEC-06 §6(4)(3): "... attended-recovery boundary wait (header_time > fenced_at + 7200s) satisfied if a recovery entry is active
-> else JOURNAL_FENCED" (which header_time is not said).

Readings evaluated on every vector whose journal holds a `recovery` entry:
  T1 (literal §6(5)): fence clears only via a `boundary` entry whose header_time > fenced_at + 7200; recovery-only => FENCED.
  T2 (§6(4)(3) with header_time = the ChainView tip_header_time; no ChainView => cannot be satisfied => FENCED).
  T2b (§6(4)(3) with header_time = the decision clock chain.now; no ChainView => FENCED).
  T3 (undocumented): clears if recovery.boundary_header_time > fenced_at + 7200 OR a boundary entry header_time > fenced_at + 7200.
A vector whose expected outcome lies after the continuity step (ADMIT, INVOKE_REPLAY at Step 5.6/§5.1 step 2, SEAL_SPENT at
Step 10c, ...) requires the fence to be cleared; JOURNAL_FENCED requires it not to be.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run

S6 = 'spec/SPEC-06-grants-and-delegation.md'
W = 7200


def journals(c):
    i = c['inputs']
    if c['runner'] == 'journal_cas_fence':
        yield i, None, (c['expected_verdict'], c['expected_refusal'])
        return
    if isinstance(i.get('journal'), dict):
        ch = i.get('chain') or next((s.get('chain') for s in (i.get('steps') or []) if isinstance(s, dict) and s.get('chain')), None)
        if c['runner'] == 'session_lifecycle':
            s0 = [s for s in i['steps'] if s['kind'] == 'session_open'][0]
            yield i['journal'], s0.get('chain'), (s0.get('want_verdict'), s0.get('want_refusal'))
        else:
            yield i['journal'], ch, (c['expected_verdict'], c['expected_refusal'])


def cleared(entries, chain, reading):
    rec = [e['body'] for e in entries if e.get('kind') == 'recovery']
    if not rec:
        return True
    r = rec[-1]
    bnd = [e['body'] for e in entries if e.get('kind') == 'boundary']
    if reading == 'T1':
        return any(b.get('header_time', 0) > r['fenced_at'] + W for b in bnd)
    if reading == 'T2':
        return bool(chain) and chain.get('tip_header_time', 0) > r['fenced_at'] + W
    if reading == 'T2b':
        return bool(chain) and chain.get('now', 0) > r['fenced_at'] + W
    return r['boundary_header_time'] > r['fenced_at'] + W or any(b.get('header_time', 0) > r['fenced_at'] + W for b in bnd)


def main():
    print('Normative text:')
    quote(S6, '(the confirmed ledger block satisfying `boundary_header_time > fenced_at + 7200s`, cleared once confirmed via `JournalEntry(kind = "boundary")` — defaulting `recovery_boundary_cleared = false` on deserialization whenever `recovery_fenced_at` is set, enforced inside `check_continuity()` -> `JOURNAL_FENCED` until cleared!)')
    quote(S6, '(3) active `write_token` held AND attended-recovery `boundary` wait (`header_time > fenced_at + 7200s`) satisfied if a `recovery` entry is active -> else `JOURNAL_FENCED`')
    fails = {'T1': [], 'T2': [], 'T2b': [], 'T3': []}
    n = 0
    for cid, c in security_cases().items():
        for j, chain, want in journals(c):
            ents = j.get('initial_entries') or []
            if not any(e.get('kind') == 'recovery' for e in ents):
                continue
            if not j.get('write_token_active', True):
                continue
            n += 1
            need = want[1] != 'JOURNAL_FENCED'   # every other expected outcome lies after the continuity step
            rec = [e['body'] for e in ents if e.get('kind') == 'recovery'][-1]
            bnd = [e['body'].get('header_time') for e in ents if e.get('kind') == 'boundary']
            res = {t: cleared(ents, chain, t) for t in ('T1', 'T2', 'T2b', 'T3')}
            for t, v in res.items():
                if v != need:
                    fails[t].append(cid)
            print(f'  {c["runner"]:17s} {cid}: fenced_at={rec["fenced_at"]} recovery.bht-fenced_at={rec["boundary_header_time"] - rec["fenced_at"]} '
                  f'boundary.ht-fenced_at={[b - rec["fenced_at"] for b in bnd]} tip_header-fenced_at={(chain or {}).get("tip_header_time", 0) - rec["fenced_at"] if chain else None} '
                  f'-> want {want} (needs cleared={need}); cleared T1/T2/T2b/T3 = {res["T1"]}/{res["T2"]}/{res["T2b"]}/{res["T3"]}')
    for t in fails:
        print(f'  reading {t} contradicts {len(fails[t])} of {n} vectors: {fails[t]}')
    finish(bool(fails['T1']) and bool(fails['T2']) and bool(fails['T2b']) and not fails['T3'],
           f'every text reading fails canonical rows (literal §6(5) boundary entry: {len(fails["T1"])}/{n}; header_time = tip header: {len(fails["T2"])}/{n}; = decision_now: {len(fails["T2b"])}/{n}); only an undocumented rule (recovery.boundary_header_time clears without a boundary entry) reproduces all {n}')


run(main)

"""Re-check of draft.21 MEDIUM E3-04(a) / M-10 (per-(holder_name, service_type, label, source_name) migration watermark had no
discriminating vector).  Models SPEC-07 §2.2 proof (d) for every migration invocation that can reach (d) (activate + fencing
statement + holder assent + dest accept) under four keyings and reports which vectors discriminate each key component.
CONFIRMED = no vector discriminates the 4-tuple from the 3-tuple (draft.21 defect persists); NOT-CONFIRMED = fixed.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, matrix_cases, quote, finish, run

S7 = 'spec/SPEC-07-services-and-portability.md'
KEYINGS = {
    '4-tuple (holder, service_type, label, source_name)': ('holder', 'service_type', 'label', 'source'),
    '3-tuple (holder, service_type, label)': ('holder', 'service_type', 'label'),
    '3-tuple w/o label (holder, service_type, source_name)': ('holder', 'service_type', 'source'),
    '2-tuple (holder, source_name)': ('holder', 'source'),
}


def watermarks(journal):
    w = []
    if isinstance(journal, dict):
        for e in journal.get('initial_entries') or []:
            if e.get('kind') == 'migration-applied':
                w.append(e['body'])
        for m in journal.get('migrations_applied') or []:
            if isinstance(m, dict):
                w.append(m)
    return w


def model(inv, comps):
    mig = inv['migration']['payload']
    pos = inv['export_bundle'].get('source_journal_pos')
    cur = {'holder': mig['holder']['name'], 'service_type': mig['service_type'], 'label': mig['label'], 'source': mig['source_executor']['name']}
    for w in watermarks(inv.get('journal')):
        ww = {'holder': w.get('holder_name'), 'service_type': w.get('service_type'), 'label': w.get('label'), 'source': w.get('source_name')}
        if all(ww[k] == cur[k] for k in comps) and w.get('source_journal_pos') is not None and pos <= w['source_journal_pos']:
            return 'REFUSE/SERVICE_MIGRATION_INVALID'
    return 'pass(d)'


def main():
    print('Normative text:')
    quote(S7, 'ALL 4 mandatory proofs evaluated in exact order `(a) -> (b) -> (c) -> (d)`')
    quote(S7, 'strictly monotonic `source_journal_pos` keyed per 4-tuple **`(holder_name, service_type, label, source_name)`**')
    invs = []
    for cid, c in security_cases().items():
        if c['runner'] == 'migration':
            invs.append((cid, c['inputs'], (c['expected_verdict'], c['expected_refusal'])))
        if c['runner'] == 'multi_step_journal':
            for s in c['inputs'].get('steps', []):
                if s.get('kind') == 'migration':
                    s2 = dict(s); s2.setdefault('journal', c['inputs'].get('journal'))
                    invs.append((cid + '/' + s['label'], s2, (s.get('want_verdict'), s.get('want_refusal'))))
    for c in matrix_cases():
        if c.get('runner') == 'migration':
            invs.append(('matrix:' + c['code'], c['inputs'], ('REFUSE', c['code'])))
    reach = []
    for cid, inv, exp in invs:
        if 'payload' not in (inv.get('migration') or {}):
            continue
        eb = inv.get('export_bundle') or {}
        if inv.get('mode', 'activate') != 'activate' or not all(k in eb for k in ('fencing_statement',)) \
                or 'holder_assent' not in inv or 'dest_accept_stmt' not in inv:
            continue
        res = {k: model(inv, v) for k, v in KEYINGS.items()}
        reach.append((cid, res, exp))
    names = list(KEYINGS)
    disc = {k: [] for k in names[1:]}
    for cid, res, exp in reach:
        for k in names[1:]:
            if res[k] != res[names[0]]:
                disc[k].append((cid, res[names[0]], res[k], exp))
    print(f'migration invocations reaching proof (d): {len(reach)}')
    for k, v in disc.items():
        print(f'  vectors where "{names[0]}" and "{k}" disagree: {len(v)}')
        for x in v:
            print('     ', x)
    finish(not disc[names[1]],
           ('no vector discriminates 4-tuple vs 3-tuple' if not disc[names[1]] else
            f'{len(disc[names[1]])} vector(s) now discriminate source_name (4- vs 3-tuple) (M-10 watermark item fixed); label component discriminated by {len(disc[names[2]])}'))


run(main)

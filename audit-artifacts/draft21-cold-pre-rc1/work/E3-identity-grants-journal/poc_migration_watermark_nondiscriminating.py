"""E3-F3: D21-FIX-23 per-(holder_name, service_type, label, source_name) migration watermark has no discriminating vector.
Models proof (d) of SPEC-07 §2.2 under the pre-D21 3-tuple key and the D21 4-tuple key for every migration
invocation that can reach (d), and shows why the two D21-FIX-23 vectors never reach (d)."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e3common import security_cases, matrix_cases, quote, finish, run


def watermarks(journal):
    w = []
    if not isinstance(journal, dict):
        return w
    for e in journal.get('initial_entries', []) or []:
        if e.get('kind') == 'migration-applied':
            w.append(e['body'])
    for m in journal.get('migrations_applied', []) or []:
        if isinstance(m, dict):
            w.append(m)
    return w


def model(inv, key4):
    mig = inv['migration']['payload']
    pos = inv['export_bundle'].get('source_journal_pos')
    k = (mig['holder']['name'], mig['service_type'], mig['label']) + ((mig['source_executor']['name'],) if key4 else ())
    for w in watermarks(inv.get('journal')):
        wk = (w.get('holder_name'), w.get('service_type'), w.get('label')) + ((w.get('source_name'),) if key4 else ())
        if wk == k and w.get('source_journal_pos') is not None and pos <= w['source_journal_pos']:
            return 'REFUSE/SERVICE_MIGRATION_INVALID'
    return 'pass(d)'


def reaches_d(inv):
    mode = inv.get('mode', 'activate')  # RUNNERS §2 default
    eb = inv.get('export_bundle') or {}
    missing = [k for k, ok in (('fencing_statement', 'fencing_statement' in eb), ('holder_assent', 'holder_assent' in inv),
                               ('dest_accept_stmt', 'dest_accept_stmt' in inv)) if not ok]
    return mode, missing


def main():
    print('Normative text:')
    quote('spec/SPEC-07-services-and-portability.md', 36, 'performs **zero journal writes**')
    quote('spec/SPEC-07-services-and-portability.md', 39, 'ALL 4 mandatory proofs evaluated in exact order `(a) -> (b) -> (c) -> (d)`')
    quote('spec/SPEC-07-services-and-portability.md', 40, '`export_bundle.fencing_statement` is a valid `source_executor`-signed `seallink-statement/1`')
    quote('spec/SPEC-07-services-and-portability.md', 43, 'keyed per 4-tuple **`(holder_name, service_type, label, source_name)`**')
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
    print(f'migration invocations scanned: {len(invs)}')
    disagree, reach = [], []
    for cid, inv, exp in invs:
        if 'migration' not in inv or 'payload' not in (inv.get('migration') or {}):
            continue
        mode, missing = reaches_d(inv)
        if cid.startswith('d21-fix23'):
            print(f'  {cid}: mode={mode} missing-for-(a)/(b)/(d)={missing} watermarks={[(w.get("source_name"), w.get("source_journal_pos")) for w in watermarks(inv.get("journal"))]} expected={exp}')
        if mode != 'activate' or missing:
            continue
        m3, m4 = model(inv, False), model(inv, True)
        reach.append((cid, m3, m4, exp))
        if m3 != m4:
            disagree.append(cid)
    print('invocations that can reach proof (d) (activate + fencing_statement + holder_assent + dest_accept_stmt):')
    for r in reach:
        print(f'  {r[0]}: 3-tuple={r[1]} 4-tuple={r[2]} expected={r[3]}')
    print('invocations where 3-tuple and 4-tuple keyings disagree:', disagree or 'none')
    finish(not disagree, f'{len(reach)} invocation(s) reach proof (d); 0 discriminate 3-tuple vs 4-tuple watermark keying')


run(main)

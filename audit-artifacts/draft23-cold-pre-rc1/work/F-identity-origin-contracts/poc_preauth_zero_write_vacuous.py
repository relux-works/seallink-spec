#!/usr/bin/env python3
"""D23-FIX-06 coverage PoC (slice F domain): do the portable vectors that assert pre-auth zero journal mutation
(`expect_zero_writes` / `expect_zero_closures`) contain any journal-write trigger that a non-conforming verifier would hit
BEFORE authentication?

Write triggers named by the text: confirmed owner-authored 0x0b frames -> durable CRED_ISSUER_CLOSED role closures
(SPEC-05 §4.1 item 4, SPEC-03:102), spent / absent_from_utxo / mempool-spent seals of the verified object -> durable SEAL_SPENT
closures (SPEC-02 §6.1, SPEC-05:63), manifest resolution with a journal -> manifest-head (SPEC-03 §3.2), origin bundles ->
origin/slot closures (SPEC-04 §3.4). If a fixture carries none of them, a verifier that persists closures before
authentication still writes nothing, so the zero-write assertion is vacuous.
Clean-room: vectors + text only."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result

D23_LIST = ['assent', 'contract_assents', 'termination', 'issuer_role', 'auth_upgrade', 'owner_command', 'statement', 'set_entry']
F_RUNNERS = {'assent', 'contract_assents', 'termination', 'issuer_role', 'owner_command', 'statement', 'set_entry', 'credential', 'notary_act'}

def triggers(c):
    i = c['inputs']; ch = i.get('chain') or {}; txs = ch.get('txs') or {}
    t = []
    for nm, lin in (ch.get('names') or {}).items():
        for u in lin.get('updates', []):
            ops = u.get('opreturns') or ([u['opreturn_hex']] if u.get('opreturn_hex') else [])
            if any(o.startswith('6a05534c4e4b0b') for o in ops):
                t.append('0x0b frame on %s@%s' % (nm, u.get('confirmed_height')))
        if lin.get('mempool_updates'):
            t.append('mempool update on %s' % nm)
    seals = []
    for key in ('contract', 'credential', 'statement', 'termination', 'notary'):
        env = i.get(key)
        if isinstance(env, dict):
            p = env.get('payload', env)
            for sk in ('seal', 'revocation_seal'):
                if isinstance(p.get(sk), dict): seals.append((key + '.' + sk, p[sk]))
            if isinstance(p.get('subject'), dict) and isinstance(p['subject'].get('seal'), dict):
                seals.append((key + '.subject.seal', p['subject']['seal']))
    for lbl, s in seals:
        tx = txs.get(s.get('txid')) or {}
        o = (tx.get('outputs') or {}).get(str(s.get('vout'))) or {}
        if o.get('spent_by_txid') or tx.get('absent_from_utxo') or o.get('absent_from_utxo'):
            t.append('spent/absent seal ' + lbl)
    if any(k in i for k in ('owner_manifest', 'manifests')) and i.get('journal') is not None:
        t.append('manifest resolution with journal (manifest-head)')
    if any(k in i for k in ('origin_bundle', 'origin_bundles_by_oid')):
        t.append('origin bundle (origin/slot closures)')
    j = i.get('journal') or {}
    if j.get('closures') or j.get('initial_entries'):
        t.append('non-empty journal seed')
    return t

def main():
    ok = anchor('spec/SPEC-03-identity-and-custody.md', 102, 'deferring **ALL** durable journal writes')
    ok &= anchor('vectors/RUNNERS.md', 208, 'when `expect_zero_writes`/`expect_zero_closures` is `true`, asserts `0` journal appends / `0` closures')
    rows = []; per_runner = {r: 0 for r in F_RUNNERS}
    for c in iter_security_cases():
        if c['runner'] not in F_RUNNERS: continue
        i = c['inputs']
        if i.get('expect_zero_writes') or i.get('expect_zero_closures'):
            per_runner[c['runner']] += 1
            rows.append((c['runner'], c['id'], c['expected_verdict'], c['expected_refusal'], triggers(c), 'journal' in i))
    vacuous = []
    for r in rows:
        print('%-16s %-58s %s/%-24s journal=%s triggers=%s' % (r[0], r[1], r[2], r[3], r[5], r[4] or 'NONE'))
        if not r[4]: vacuous.append(r)
    print('zero-write-asserting vectors per slice-F runner:', per_runner)
    missing = [r for r in D23_LIST if r in F_RUNNERS and per_runner.get(r, 0) == 0]
    print('D23-FIX-06 entrypoints (slice F) with no zero-write vector at all:', missing)
    print('vacuous zero-write vectors (no pre-auth write trigger present):', [v[1] for v in vacuous])
    confirmed = ok and len(vacuous) >= 3 and {'assent', 'contract_assents', 'termination'} <= {v[0] for v in vacuous}
    result(confirmed, '%d of %d zero-write vectors carry no pre-auth write trigger (verify_assent/verify_contract_assents/verify_termination '
           'among them) and verify_issuer_role_at_height has no zero-write vector, so D23-FIX-06 is unasserted for those entrypoints'
           % (len(vacuous), len(rows)))

if __name__ == '__main__':
    run(main)

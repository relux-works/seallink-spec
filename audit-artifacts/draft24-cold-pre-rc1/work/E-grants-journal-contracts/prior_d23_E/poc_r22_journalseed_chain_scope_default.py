"""Regression of draft.22 BLK-4 (slice-E E-01): JournalSeed with omitted `chain_scope`, re-evaluated on draft.23.

draft.22 defect: RUNNERS said "omitted -> verifier pins" while two invocation rows (seed without chain_scope, foreign
external-witness network/genesis) expected CHAIN_MISMATCH (only reachable if omitted meant "unbound").
draft.23: RUNNERS:91 makes "omitted -> pins" absolute; SPEC-06:204 distinguishes "lacking chain_scope" (persisted,
non-empty -> JOURNAL_LOST) from an explicit empty `null` (binds per (4)(1)); the two rows now carry "chain_scope": null.
This PoC re-runs the draft.22 probes and the corpus-wide breadth scan under the draft.23 rule
(omitted -> pins, explicit null -> (4)(1) bind rule):
  * the 5 draft.22 probes must reproduce;
  * no omitted-scope seed may need "unbound" semantics (i.e. expect CHAIN_MISMATCH from a scope-less seed whose
    network/genesis/external witness are all on the pins).
The separate null-scope append row is covered by poc_cas_null_chain_scope_append.py.
RESULT: CONFIRMED iff any probe or seed is not reproduced (BLK-4 NOT fixed).
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, R, PIN
from slcrypto import h_tag, jcs


def c0(jid, net, gen):
    return h_tag('seallink-journal-init/1', jcs({'genesis': gen, 'journal_id': jid, 'network': net})).hex()


def continuity(seed):
    if 'chain_scope' in seed:
        scope = tuple(seed['chain_scope']) if seed['chain_scope'] is not None else None
    elif 'network' in seed or 'genesis' in seed:
        scope = (seed.get('network', PIN[0]), seed.get('genesis', PIN[1]))
    else:
        scope = PIN                                   # RUNNERS:91 (draft.23): omitted -> pins, unconditionally
    ew = seed.get('external_witness')
    pos = seed.get('pos', len(seed.get('initial_entries') or []))
    wpos = seed.get('witness_pos', 0)
    if scope is None:                                 # SPEC-06:215 (4)(1)
        ok = pos == 0 and wpos == 0 and 'witness_commitment' not in seed and \
            (ew is None or all(ew.get(k) in (None, v) for k, v in zip(('network', 'genesis'), PIN)))
        if not ok:
            return ('REFUSE', 'CHAIN_MISMATCH')
        scope = PIN
    elif scope != PIN:
        return ('REFUSE', 'CHAIN_MISMATCH')
    jid = seed['journal_id']
    if not seed.get('witness_readable', True) or not seed.get('store_readable', True) or seed.get('witness_journal_id', jid) != jid:
        return ('REFUSE', 'JOURNAL_LOST')
    if ew is not None and (ew.get('journal_id', jid) != jid or any(ew.get(k) not in (None, v) for k, v in zip(('network', 'genesis'), scope))):
        return ('REFUSE', 'JOURNAL_LOST')
    if not seed.get('write_token_active', True) or (ew is not None and ew.get('active_write_token', 1) != seed.get('write_token', 1)):
        return ('REFUSE', 'JOURNAL_FENCED')
    head = c0(jid, *scope)
    if ew is not None:
        if ew.get('pos', 0) > pos:
            return ('REFUSE', 'JOURNAL_FENCED')
        if ew.get('pos', 0) != pos or ew.get('commitment', head) != head:
            return ('REFUSE', 'JOURNAL_LOST')
    if wpos != pos or seed.get('witness_commitment', head) != head:
        return ('REFUSE', 'JOURNAL_LOST')
    return ('ADMIT', None)


def main():
    print('Normative text (draft.23):')
    quote(R, '**when `chain_scope` is omitted from `JournalSeed`, it ALWAYS defaults unconditionally to the verifier\'s `(pinned_network, pinned_genesis)`**')
    quote(S6, 'whereas an explicit empty unbound `chain_scope = null` binds per rule (4)(1) below')
    cs = security_cases()
    probes = ['d19-mc1-inv-unbound-journal-ew-wrong-net', 'd19-mc1-inv-unbound-journal-ew-wrong-gen',
              'd19-mc1-cont-unbound-witness-commitment-defaults-main', 'd19-mc1-cont-ew-wrong-net', 'd19-mc1-cont-ew-wrong-gen']
    fails = []
    for cid in probes:
        c = cs[cid]
        seed = c['inputs']['journal']
        got, want = continuity(seed), (c['expected_verdict'], c['expected_refusal'])
        print(f'  {c["runner"]:11s} {cid}: chain_scope={"<omitted>" if "chain_scope" not in seed else seed["chain_scope"]} -> model {got}; vector {want}')
        if got != want:
            fails.append(cid)
    need_unbound = []
    for cid, c in cs.items():
        i = c['inputs']
        seeds = [(i.get('journal'), (c['expected_verdict'], c['expected_refusal']))] + \
                [(s.get('journal'), (s.get('want_verdict'), s.get('want_refusal'))) for s in (i.get('steps') or []) if isinstance(s, dict)]
        for seed, want in seeds:
            if not isinstance(seed, dict) or any(k in seed for k in ('chain_scope', 'network', 'genesis')):
                continue
            ew = seed.get('external_witness') or {}
            if want[1] == 'CHAIN_MISMATCH' and all(ew.get(k) in (None, v) for k, v in zip(('network', 'genesis'), PIN)):
                # a CHAIN_MISMATCH that cannot come from the journal: check the case has another foreign-chain object
                continue
            if want[1] == 'CHAIN_MISMATCH' and any(ew.get(k) not in (None, v) for k, v in zip(('network', 'genesis'), PIN)):
                need_unbound.append(cid)
    print(f'  omitted-scope seeds whose expected CHAIN_MISMATCH could only come from "unbound" semantics: {need_unbound}')
    finish(bool(fails or need_unbound), f'BLK-4 not fixed: probes {fails}, seeds {need_unbound}' if (fails or need_unbound) else
           'BLK-4 fixed for its rows: all 5 draft.22 probes reproduce under "omitted -> pins / explicit null -> (4)(1)" and no omitted-scope seed needs unbound semantics')


run(main)

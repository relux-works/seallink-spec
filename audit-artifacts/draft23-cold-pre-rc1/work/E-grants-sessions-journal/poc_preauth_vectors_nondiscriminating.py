"""E-NEW (draft.23) / regression of draft.22 M-14: the D23-FIX-06 zero-pre-auth vectors cannot detect a pre-auth write.

draft.23 normative rule (now core):
  SPEC-06:204 "Universal Core zero-pre-auth journal mutation invariant (`D23-FIX-06`, `D23-FIX-14`): Across **ALL**
    SealLink verifier entrypoints without exception — including `verify_set_entry`, ..., `verify_assent`,
    `verify_contract_assents`, `verify_termination`, ... — verifiers MUST defer **ALL request-triggered durable
    `FencedJournal` / CAS writes** ... strictly until **AFTER** cryptographic authentication ... succeeds"
  SPEC-01:243 (Step 9b.4) "verify cryptographic self-consistency of every signature ... Because Step 9b.4 runs inside
    the wire pipeline before any domain checks ..."
  RUNNERS §3.3: every entrypoint row starts with "Wire ->".
Published claim (CHANGELOG D23-FIX-06/-14, informative): "Completed universal pre-auth zero-journal-mutation hardening
  across `verify_assent`, `verify_contract_assents`, `verify_termination`, `verify_issuer_role_at_height`,
  `verify_auth_upgrade`, `verify_owner_command`, `verify_statement`, and `verify_set_entry`" + "98 new portable vectors
  covering `D23-FIX-01..14`".
Method: every vector (or multi_step_journal step) carrying a zero-write/zero-closure assertion is classified. If the
entrypoint's own signed input fails BIP-340 self-consistency against its embedded policy (SL-WIRE-013), the refusal
happens at wire Step 9b.4, before any chain, journal or authentication stage; a verifier that writes closures or
manifest heads before authentication still passes such a vector, so it cannot discriminate the rule.
RESULT: CONFIRMED iff at least one D23-FIX-06-claimed entrypoint has no discriminating zero-write vector.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ecommon import security_cases, quote, finish, run, S6, S1, R, CL, find, line
from slcrypto import bip340_verify, signing_digest

SUBJECT = {'assent': ['assent'], 'contract_assents': ['assents'], 'termination': ['termination'], 'auth_upgrade': ['upgrade'],
           'owner_command': ['command'], 'statement': ['statement'], 'credential': ['credential'], 'notary_act': ['notary'],
           'auth_challenge': ['challenge'], 'log_checkpoint': ['checkpoint'], 'set_entry': []}
ENTRY = {'assent': 'verify_assent', 'contract_assents': 'verify_contract_assents', 'termination': 'verify_termination',
         'auth_upgrade': 'verify_auth_upgrade', 'owner_command': 'verify_owner_command', 'statement': 'verify_statement',
         'set_entry': 'verify_set_entry', 'credential': 'verify_credential', 'notary_act': 'verify_notary_act',
         'auth_challenge': 'verify_auth_challenge', 'log_checkpoint': 'verify_log_checkpoint', 'issuer_role': 'verify_issuer_role_at_height'}
CLAIMED = ['verify_assent', 'verify_contract_assents', 'verify_termination', 'verify_issuer_role_at_height',
           'verify_auth_upgrade', 'verify_owner_command', 'verify_statement', 'verify_set_entry']


def self_consistent(env):
    pol = env['signatures'].get('policy', {})
    if pol.get('alg') is not None:
        return None      # non-BIP-340 device signature: not evaluated here
    d = signing_digest(env['payload'])
    return all(s['pk'] in pol['pks'] and bip340_verify(s['pk'], d, s['sig']) for s in env['signatures']['sigs'])


def units(c):
    i = c['inputs']
    if i.get('expect_zero_writes') or i.get('expect_zero_closures'):
        yield c['runner'], i, (c['expected_verdict'], c['expected_refusal'])
    if c['runner'] == 'multi_step_journal':
        for s in i.get('steps', []):
            if s.get('expect_entries_delta') == 0 or s.get('expect_closures_delta') == 0:
                yield s.get('kind'), s, (s.get('want_verdict'), s.get('want_refusal'))


def main():
    print('Normative text / claim:')
    quote(S6, '**Universal Core zero-pre-auth journal mutation invariant (`D23-FIX-06`, `D23-FIX-14`):** Across **ALL** SealLink verifier entrypoints without exception')
    quote(S1, 'Because Step 9b.4 runs inside the wire pipeline before any domain checks')
    quote(CL, 'Completed universal pre-auth zero-journal-mutation hardening across `verify_assent`, `verify_contract_assents`, `verify_termination`, `verify_issuer_role_at_height`')
    n204 = find(S6, '**Universal Core zero-pre-auth journal mutation invariant')
    listed = 'verify_issuer_role_at_height' in line(S6, n204)
    print(f'  verify_issuer_role_at_height named in the SPEC-06:{n204} entrypoint list: {listed} (covered only by "ALL ... without exception")')
    n207 = find(R, '| `issuer_role` | Security |')
    can_assert = 'expect_zero_writes' in line(R, n207) or 'expect_zero_closures' in line(R, n207)
    print(f'  RUNNERS:{n207} issuer_role runner offers expect_zero_writes/expect_zero_closures: {can_assert}; '
          f'multi_step_journal step kinds include issuer_role: {"issuer_role" in line(R, find(R, "| `multi_step_journal` |"))}')
    table = {}
    for cid, c in security_cases().items():
        for kind, holder, want in units(c):
            if kind not in ENTRY:
                continue
            envs = []
            for key in SUBJECT.get(kind, []):
                v = holder.get(key)
                envs += v if isinstance(v, list) else [v]
            sc = [self_consistent(e) for e in envs if isinstance(e, dict) and 'signatures' in e]
            wire_level = any(x is False for x in sc)
            table.setdefault(ENTRY[kind], []).append((cid, want, 'wire-9b.4 (non-discriminating)' if wire_level else 'post-wire'))
    bad = []
    for ep in CLAIMED + ['verify_credential', 'verify_notary_act', 'verify_auth_challenge', 'verify_log_checkpoint']:
        rows = table.get(ep, [])
        disc = [r for r in rows if r[2] == 'post-wire']
        print(f'  {ep:32s} zero-write vectors={len(rows):2d} discriminating={len(disc)}')
        for r in rows:
            print(f'      {r[0]} {r[1]} -> {r[2]}')
        if ep in CLAIMED and not disc:
            bad.append(ep)
    finish(bool(bad), f'{len(bad)}/{len(CLAIMED)} D23-FIX-06-claimed entrypoints have no discriminating zero-write vector: {bad} '
                      f'(their new vectors carry signatures that fail Step 9b.4 self-consistency, so the refusal precedes every journal-touching stage)'
           if bad else 'every claimed entrypoint has a discriminating zero-write vector')


run(main)

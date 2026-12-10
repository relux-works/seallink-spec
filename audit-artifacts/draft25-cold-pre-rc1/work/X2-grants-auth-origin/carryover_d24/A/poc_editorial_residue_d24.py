#!/usr/bin/env python3
"""A-06 PoC (clean-room; normative text + vectors; no tools/ import).  Editorial / LOW residue relevant to deriving
security rows:
 (1) SPEC-04:265 (added in draft.24, D24-FIX-09/F-21) defines a normative matching rule through an implementation
     identifier `_party_matches_actor` (same class as draft.23 L-9, which D24-FIX-16 claims fixed); SPEC-03:181 (auth-upgrade,
     used by row d19-mc2-au-fido2-sub-localhost-refuse) still relies on `_rp_id_matches_service`;
 (2) PROFILE-mail-v1:110 cites "Step 11e" for the folder refusal; SPEC-06 §4 Step 11 has only 11a-11d;
 (3) RUNNERS.md:95 classifies journal=None behaviour for 16 entrypoints, but 12 security runners (assent, contract_assents,
     termination, verdict, issuer_role, set_entry, member_entry_proof, cert_entry_proof, seal, single_use_seal, chain_obs,
     historical_rereg) are in neither list although most of their rows omit `journal`.
"""
import json, re, subprocess, sys

def main():
    s04 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read().splitlines()
    s04_23 = subprocess.run(['git', 'show', '945e99c:spec/SPEC-04-origin-and-guardianship.md'], capture_output=True, check=True).stdout.decode()
    s03 = open('spec/SPEC-03-identity-and-custody.md', encoding='utf-8').read().splitlines()
    # X2 d25 adapter: content-based (any line) instead of fixed d24 line numbers
    c1 = any('`_party_matches_actor`' in l for l in s04) and '_party_matches_actor' not in s04_23
    c1b = any('`_rp_id_matches_service`' in l for l in s03)
    print('(1) SPEC-04:265 uses `_party_matches_actor` (new in d24):', c1, '| SPEC-03:181 uses `_rp_id_matches_service`:', c1b)
    pm = open('profiles/PROFILE-mail-v1.md', encoding='utf-8').read().splitlines()
    s06 = open('spec/SPEC-06-grants-and-delegation.md', encoding='utf-8').read()
    c2 = any('Step 11e' in l for l in pm) and not re.search(r'\b11e\.', s06)
    print('(2) PROFILE-mail-v1 cites "Step 11e":', any('Step 11e' in l for l in pm), '| SPEC-06 defines 11e:', bool(re.search(r'\b11e\.', s06)))
    r95 = open('vectors/RUNNERS.md', encoding='utf-8').read()
    m_req = re.search(r'Entrypoints requiring a journal \(([^)]*)\)', r95); m_ro = re.search(r'stateless/read-only entrypoints \(([^)]*)\)', r95)
    if m_req and m_ro:
        named = set(re.findall(r'`([a-z_]+)`', m_req.group(1) + ' ' + m_ro.group(1)))
    else:  # draft.25 RUNNERS JournalSeed bullet: (a) journal-required (b) optional-journal read-only (c) journal-constructing (d) stateless
        lists = re.findall(r'\*\*(?:journal-required entrypoints|optional-journal read-only entrypoints|dedicated journal-constructing runners|stateless / non-journal runners)\*\* \(([^)]*)\)', r95)
        print('    X2 d25: RUNNERS JournalSeed bullet carries', len(lists), 'classification lists')
        named = set(re.findall(r'`([a-z_0-9]+)`', ' '.join(lists)))
    d = json.load(open('vectors/security-conformance.json'))
    from collections import Counter
    cnt = Counter(); nojournal = Counter()
    for c in d['cases']:
        cnt[c['runner']] += 1
        if 'journal' not in c['inputs']: nojournal[c['runner']] += 1
    cand = ['assent', 'contract_assents', 'termination', 'verdict', 'issuer_role', 'set_entry', 'member_entry_proof',
            'cert_entry_proof', 'seal', 'single_use_seal', 'chain_obs', 'historical_rereg']
    missing = [x for x in cand if x not in named]
    rows_dep = sum(nojournal[x] for x in missing)
    print('(3) RUNNERS journal classification names', len(named), 'entrypoints; unclassified security runners:', missing, '| their rows without journal:', rows_dep, 'of', sum(cnt[x] for x in missing))
    c3 = len(missing) == 12 and rows_dep > 0
    ok = c1 and c1b and c2 and c3
    print('RESULT:', 'CONFIRMED' if ok else 'NOT-CONFIRMED', '- editorial residue (implementation identifiers, phantom Step 11e, incomplete journal=None classification) present' if ok else '- not all items hold')
    return 0 if ok else 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:  # noqa
        print('RESULT: NOT-CONFIRMED - error:', repr(e)); sys.exit(2)

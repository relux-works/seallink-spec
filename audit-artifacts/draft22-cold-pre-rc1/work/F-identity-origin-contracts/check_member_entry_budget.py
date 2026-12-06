#!/usr/bin/env python3
"""Task 3 (slice F): seallink-member-entry/1 <= 8,192 B budget — prose vs registry vs schema.

Constructs the byte-maximal schema-valid seallink-member-entry/1 (and the enclosing MemberEntryProof)
from schemas/manifest.schema.json#/$defs/MemberEntry + common.schema.json bounds, validates it with
Draft 2020-12 (jsonschema 4.23), measures Restricted-JCS bytes and compares with registry max_bytes.
Prints RESULT: CONFIRMED if a schema-valid entry can exceed the cap (i.e. a finding), else NOT-CONFIRMED
(budget holds = verified clean).  Run from repo root with the venv python."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import slschema
from fcommon import jcs

def main():
    reg = slschema.registry('.')
    ot = slschema.object_types('.')
    cap = ot['seallink-member-entry/1']['max_bytes']
    spec01 = open('spec/SPEC-01-wire-and-crypto.md', encoding='utf-8').read()
    print('registry max_bytes(seallink-member-entry/1) =', cap)
    print('SPEC-01 SL-WIRE-001 states 8192 B for member-entry:', '`8192` B for `seallink-member-entry/1`' in spec01)
    print('SPEC-01 Step 7 lists 8192 for member-entry -> WIRE_SIZE:', '`8192` for `seallink-member-entry/1`' in spec01)
    # byte-maximal values per schema bounds (all ASCII -> no JCS escapes)
    name255 = 'a' * 255                      # NameStr ^[a-z0-9][a-z0-9./_-]{0,254}$
    net64 = 'abcdefghijklmnopqrstuvwxyz01234:' + 'b' * 32   # Network qualified form, 64 chars
    assert len(net64) == 64, len(net64)
    pk = lambda i: '02' + ('%064x' % (i + 1))
    multisig15 = {'kind': 'multisig', 'm': 15, 'pks': [pk(i) for i in range(15)]}
    candidates = {
        'multisig15': multisig15,
        'either_of_2(5,5)': {'kind': 'branch', 'template': 'either_of_2', 'keys': {'a': pk(100), 'b': {'m': 5, 'pks': [pk(200 + i) for i in range(5)]}}},
        'both_of_2(5,5)': {'kind': 'branch', 'template': 'both_of_2', 'keys': {'a': {'m': 5, 'pks': [pk(300 + i) for i in range(5)]}, 'b': {'m': 5, 'pks': [pk(400 + i) for i in range(5)]}}},
        'arbiter_or_both(5)': {'kind': 'branch', 'template': 'arbiter_or_both', 'keys': {'a': pk(500), 'b': pk(501), 'arbiter': {'m': 5, 'pks': [pk(600 + i) for i in range(5)]}}},
    }
    best = max(candidates, key=lambda k: len(jcs(candidates[k])))
    print('largest OwnerScriptPolicy variant:', best, len(jcs(candidates[best])), 'B')
    roles = [('r%02d' % i) + 'x' * 61 for i in range(16)]   # RoleTag max 64 chars, 16 unique
    entry = {
        'type': 'seallink-member-entry/1', 'network': net64, 'owner': name255, 'salt': 'f' * 64,
        'name': 'b' * 255, 'registration': {'txid': 'e' * 64, 'vout': 4294967295},
        'owner_policy': candidates[best], 'roles': roles,
        'seal': {'txid': 'd' * 64, 'vout': 4294967295, 'script_policy': dict(candidates[best], pks=[pk(1000 + i) for i in range(15)]) if best == 'multisig15' else candidates[best]},
    }
    errs = slschema.errors('seallink-member-entry/1', entry, '.')
    print('schema errors on maximal entry:', errs or 'none')
    n = len(jcs(entry))
    print('maximal schema-valid member entry JCS bytes =', n, '(cap', cap, ', headroom', cap - n, ')')
    # enclosing MemberEntryProof (runner/bundle object; not a registered wire type)
    head = {'type': 'seallink-set-head/1', 'network': net64, 'owner': name255, 'set_kind': 'members', 'seq': 9007199254740991, 'merkle_root': 'c' * 64}
    proof = {'leaf_digest': 'a' * 64, 'root': 'c' * 64, 'steps': [{'side': 'R', 'hash': '9' * 64} for _ in range(34)]}
    mep = {'head': head, 'entry': entry, 'proof': proof}
    print('maximal MemberEntryProof JCS bytes =', len(jcs(mep)), '; proof-only bytes =', len(jcs(proof)),
          '; typical (64-char net/owner, 1-of-1) proof ~', len(jcs({'head': dict(head, network='main', owner='id/acme'), 'entry': dict(entry, network='main', owner='id/acme', name='id/bob', owner_policy={'kind':'key','pk':pk(1)}, seal={'txid':'d'*64,'vout':0,'script_policy':{'kind':'key','pk':pk(2)}}, roles=['member']), 'proof': proof})))
    if errs:
        print('RESULT: NOT-CONFIRMED error: constructed entry is not schema-valid'); return 2
    if n > cap:
        print('RESULT: CONFIRMED a schema-valid seallink-member-entry/1 reaches %d B > %d B cap' % (n, cap)); return 0
    print('RESULT: NOT-CONFIRMED maximal schema-valid seallink-member-entry/1 is %d B <= %d B (cap holds; over-cap -> WIRE_SIZE at SPEC-01 Step 7)' % (n, cap))
    return 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as e:
        print('RESULT: NOT-CONFIRMED error: %r' % (e,)); sys.exit(2)

#!/usr/bin/env python3
"""BLOCKER PoC: draft.23 SPEC-04:62 (rewritten by D23-FIX-12) maps an owner-authored write of a conflicting alien
link.origin to ORIGIN_UNVERIFIED, reserving ORIGIN_BINDING_INVALID for post-activation 0x13 B_2 lineages. Canonical row
`d21-fix28-orig-auto-conflicting-link-origin-refuse` is exactly that write on an initial (0x0c, seq 1) B_1 lineage with no
0x13 anywhere, and pins REFUSE / ORIGIN_BINDING_INVALID. Clean-room: vectors + normative text only."""
import sys, os, json, gzip, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run, result, REPO
import cl_ledger as C
from slcrypto import object_id

ROW = 'd21-fix28-orig-auto-conflicting-link-origin-refuse'
NDJSON = os.path.join(REPO, 'audit-artifacts/draft23-cold-pre-rc1/work/lead/runs/canonical_full_seed1.ndjson.gz')

def ops(u):
    out = u.get('opreturns') or ([u['opreturn_hex']] if u.get('opreturn_hex') else [])
    return [o if isinstance(o, str) else (o.get('script_pubkey_hex') or '') for o in out]

def main():
    ok = anchor('spec/SPEC-04-origin-and-guardianship.md', 62, 'whereas writing a conflicting alien `link.origin != origin_id` on an owner-authored update refuses `ORIGIN_UNVERIFIED` (or `ORIGIN_BINDING_INVALID` on post-activation `0x13` `B_2` lineages per `§6.1`)')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 256, 'whereas writing a conflicting alien `link.origin != origin_id` MUST refuse **`ORIGIN_BINDING_INVALID`**')
    ok &= anchor('spec/SPEC-04-origin-and-guardianship.md', 209, '(and likewise for initial `B_1` binding at `h_bind`, NEVER inspecting future updates')
    c = next(x for x in iter_security_cases() if x['id'] == ROW)
    i = c['inputs']; ch = i['chain']; ob = i['origin_bundle']
    oid = object_id(ob['origin']['payload'])
    nb = ob['name_binding']
    print('  expected (vector): %s/%s; origin_id=%s..; name_binding.binding_mode=%s seq=%s name=%s' % (c['expected_verdict'], c['expected_refusal'], oid[:16], nb.get('binding_mode'), nb.get('seq'), nb.get('name')))
    print('  bundle keys:', sorted(ob))
    n13 = sum(1 for l in ch['names'].values() for u in l.get('updates', []) for o in ops(u) if o.startswith('6a05534c4e4b13'))
    n13 += sum(1 for t in ch['txs'].values() for o in (t.get('outputs') or {}).values() if (o.get('script_pubkey_hex') or '').startswith('6a05534c4e4b13'))
    print('  0x13 frames anywhere in the snapshot:', n13, '| voluntary_rebind_bindings presented:', 'voluntary_rebind_bindings' in ob)
    # 0x0c binding tx and target
    btx = ch['txs'][ob['name_binding_txid']]
    fr = [bytes.fromhex(o['script_pubkey_hex']) for o in btx['outputs'].values() if o.get('script_pubkey_hex', '').startswith('6a05534c4e4b0c')][0]
    tgt = fr[8 + 33:8 + 65].hex(); h_bind = btx['confirmed_height']
    lin = ch['names'][nb['name']]
    print('  0x0c at h_bind=%d targets %s..; B_1 registration %s..' % (h_bind, tgt[:16], lin['registration']['txid'][:16]))
    alien = None
    prev = None
    for k, u in enumerate(lin['updates']):
        p = C.parse_cnamescript(bytes.fromhex(u['output_script_hex']))
        v = json.loads(p['args'][-1].decode())
        lo = (v.get('link') or {}).get('origin')
        pi = u.get('prev_input') or {}
        owner_auth = k > 0 and pi.get('sighash_bytes') == [1] and pi.get('witness_policy') == prev['owner_policy'] and \
            C.parse_cnamescript(bytes.fromhex(prev['output_script_hex']))['trailing'] == p['trailing']
        print('    update[%d] h=%d op=%s owner_authored=%s link.origin=%s' % (k, u['confirmed_height'], u['op'], owner_auth if k else 'FIRSTUPDATE self_funded=%s' % u.get('firstupdate_self_funded'), (lo or '-')[:16]))
        if k and owner_auth and lo and lo != oid:
            alien = (k, u['confirmed_height'])
        prev = u
    first_ok = json.loads(C.parse_cnamescript(bytes.fromhex(lin['updates'][0]['output_script_hex']))['args'][-1].decode())['link']['origin'] == oid
    canon = None
    if os.path.exists(NDJSON):
        for line in gzip.open(NDJSON, 'rt'):
            if ('"%s"' % ROW) in line: canon = json.loads(line)
    print('  canonical NDJSON row:', canon)
    print('  text-derived outcome: binding invariants at h_bind hold (FIRSTUPDATE link.origin == origin_id: %s; alien write at h=%s > h_bind=%d), '
          'lineage is not a 0x13 B_2 -> SPEC-04:62 -> REFUSE/ORIGIN_UNVERIFIED' % (first_ok, alien[1] if alien else None, h_bind))
    # sibling row from the same D21-FIX-28 family: latest B_1 update is non-SIGHASH_ALL (inert, SPEC-02:151-152)
    sib = next(x for x in iter_security_cases() if x['id'] == 'd21-fix28-orig-auto-non-owner-last-upd-refuse')
    sl = sib['inputs']['chain']['names'][sib['inputs']['origin_bundle']['name_binding']['name']]['updates']
    last = sl[-1]; pl = C.parse_cnamescript(bytes.fromhex(last['output_script_hex'])); pp = C.parse_cnamescript(bytes.fromhex(sl[-2]['output_script_hex']))
    print('  sibling d21-fix28-orig-auto-non-owner-last-upd-refuse: expected %s/%s; last update h=%d sighash=%s same_spk=%s link.origin=%s' % (
        sib['expected_verdict'], sib['expected_refusal'], last['confirmed_height'], (last.get('prev_input') or {}).get('sighash_bytes'),
        pl['trailing'] == pp['trailing'], (json.loads(pl['args'][-1].decode()).get('link') or {}).get('origin', '-')[:16]))
    import re
    spec = open(os.path.join(REPO, 'spec/SPEC-04-origin-and-guardianship.md'), encoding='utf-8').read() + open(os.path.join(REPO, 'spec/SPEC-02-ledger-and-names.md'), encoding='utf-8').read()
    hits = [m.start() for m in re.finditer('ORIGIN_BINDING_INVALID', spec) if re.search('writer|SIGHASH_NONE|non-owner|owner-authored', spec[max(0, m.start() - 300):m.start()]) and 'alien' not in spec[max(0, m.start() - 300):m.start()]]
    print('  ORIGIN_BINDING_INVALID mentions tied to writer/non-owner wording in SPEC-02/04 (excluding alien-link rules):', len(hits))
    anchor('spec/SPEC-02-ledger-and-names.md', 152, 'suspends `writer_verified = false` **only until the next clean `SIGHASH_ALL` self-update**')
    confirmed = ok and alien is not None and alien[1] > h_bind and n13 == 0 and first_ok and tgt == lin['registration']['txid'] \
        and c['expected_refusal'] == 'ORIGIN_BINDING_INVALID' and nb.get('binding_mode') == 'initial'
    result(confirmed, 'row %s pins ORIGIN_BINDING_INVALID for an owner-authored alien link.origin on an initial B_1 lineage (no 0x13); '
           'SPEC-04:62 (D23-FIX-12 wording) gives ORIGIN_UNVERIFIED' % ROW)

if __name__ == '__main__':
    run(main)

#!/usr/bin/env python3
"""F-01 PoC: the 0x0c target-promotion outcome for an unspent self-funded target whose owner_policy is
`unknown_unspent_spk` is underdetermined by the corpus; the canonical vector
`d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-no-resurrect-refuse` (REFUSE / ORIGIN_STATUS_INCOMPLETE)
needs a rule the text does not state.

Clean-room: reads only spec/, RUNNERS.md, registry and vectors/.  Run from the repo root with the venv python.

Steps
 1. Anchors: SPEC-04:209 (never aborted *solely because* unknown_unspent_spk, incl. the "(or whose valid 22-byte
    P2WPKH ... trailing scriptPubKey is unspent)" clause), SPEC-04:211 (ALL invariants hold -> unconditionally promote),
    SPEC-03:43 (disjointness over keys observable on chain AND disclosed in the verification context),
    RUNNERS.md:117 (names[] authoritative even in REFUSE snapshots that omit non-essential txs[]).
 2. Structural diff of the ADMIT sibling vs the REFUSE vector: only (a) the target value adds a link.grant
    role key, (b) the target FIRSTUPDATE / NAME_NEW txs are not materialized in txs[], (c) block_time values.
 3. The note's stated cause ("unknown_unspent_spk and role key") has no normative anchor: no corpus file ties
    unknown_unspent_spk (or an unknown owner key) to a refusal when role keys are present.
 4. SL-IDEN-003 disjointness is decidable with the disclosed final B_2 JSON owner key: owner x-only != link.grant.
 5. Control: d17-b02 (ADMIT_WARD) has its 0x0c target FIRSTUPDATE tx equally absent from txs[] and absent_txids,
    so "target tx not materialized => ORIGIN_STATUS_INCOMPLETE" would contradict that canonical vector.
 => Text-following verifier (names[] authoritative, never-abort clause, disclosed-key disjointness) promotes B_2 and
    returns ADMIT_WARD for the REFUSE vector; the vector pins REFUSE/ORIGIN_STATUS_INCOMPLETE.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import load_security_cases, anchor, corpus_text, run
import cl_ledger as C
from casediff import flat

ADMIT = 'd21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit'
REFUSE = 'd21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-no-resurrect-refuse'
CTRL = 'd17-b02-recovery-firstupdate-non-self-funded-aborted-admit'
B2 = 'id/d21-13-b2'


def target_value(case):
    u = case['inputs']['chain']['names'][B2]['updates'][0]
    p = C.parse_cnamescript(bytes.fromhex(u['output_script_hex']))
    return u, json.loads(p['args'][-1].decode('utf-8')), p['trailing'].hex()


def main():
    print('[1] normative anchors')
    ok = all([
        anchor('spec/SPEC-04-origin-and-guardianship.md', 209, 'MUST **NEVER** be aborted as `aborted_rec_invalid` **solely because** its `owner_policy` is `unknown_unspent_spk`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 209, '(or whose valid 22-byte P2WPKH / 34-byte P2WSH trailing `scriptPubKey` is unspent)'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 211, 'If ALL purely on-chain target invariants hold, the automaton **unconditionally promotes**'),
        anchor('spec/SPEC-03-identity-and-custody.md', 43, 'every key disclosed in the current verification context'),
        anchor('vectors/RUNNERS.md', 117, 'even in minimal negative `REFUSE` snapshots that omit non-essential `txs[]` materialization'),
    ])
    cs = load_security_cases(ids={ADMIT, REFUSE, CTRL})
    a, r, k = cs[ADMIT], cs[REFUSE], cs[CTRL]
    print('[2] expectations: ADMIT=%s/%s  REFUSE=%s/%s  CTRL=%s/%s' % (a['expected_verdict'], a['expected_refusal'], r['expected_verdict'], r['expected_refusal'], k['expected_verdict'], k['expected_refusal']))
    print('    REFUSE note:', r['note'])
    ua, va, ta = target_value(a)
    ur, vr, tr = target_value(r)
    print('    ADMIT  target FU: sf=%s owner_policy=%s trailing=%s value.link keys=%s' % (ua.get('firstupdate_self_funded'), ua['owner_policy']['kind'], ta, sorted(va['link'])))
    print('    REFUSE target FU: sf=%s owner_policy=%s trailing=%s value.link keys=%s' % (ur.get('firstupdate_self_funded'), ur['owner_policy']['kind'], tr, sorted(vr['link'])))
    same_target = (ua['txid'] == ur['txid'] and ta == tr and len(bytes.fromhex(tr)) == 22 and tr.startswith('0014')
                   and ua['owner_policy']['kind'] == ur['owner_policy']['kind'] == 'unknown_unspent_spk'
                   and ua.get('firstupdate_self_funded') is True and ur.get('firstupdate_self_funded') is True)
    fa, fr = flat(a), flat(r)
    diff = sorted(p for p in set(fa) | set(fr) if fa.get(p, '<absent>') != fr.get(p, '<absent>'))
    cats = {'meta': 0, 'txs': 0, 'blocks': 0, 'block_time': 0, 'target_value': 0, 'other': []}
    for p in diff:
        if p in ('/id', '/expected_verdict', '/expected_refusal', '/note', '/inputs/expect_active_name'):
            cats['meta'] += 1
        elif p.startswith('/inputs/chain/txs/'):
            cats['txs'] += 1
        elif p.startswith('/inputs/chain/blocks/'):
            cats['blocks'] += 1
        elif p.endswith('/block_time'):
            cats['block_time'] += 1
        elif p == '/inputs/chain/names/%s/updates[0]/output_script_hex' % B2:
            cats['target_value'] += 1
        else:
            cats['other'].append(p)
    print('[3] flattened diff ADMIT vs REFUSE: %d paths -> %s' % (len(diff), {k2: (v if not isinstance(v, list) else v[:5]) for k2, v in cats.items()}))
    tx_ok = ur['txid'] not in r['inputs']['chain']['txs'] and ua['txid'] in a['inputs']['chain']['txs']
    print('    target FIRSTUPDATE tx materialized: ADMIT=%s REFUSE=%s; REFUSE absent_txids=%s' % (ua['txid'] in a['inputs']['chain']['txs'], ur['txid'] in r['inputs']['chain']['txs'], r['inputs']['chain'].get('absent_txids')))
    corpus = corpus_text()
    hits = [(f, t.count('unknown_unspent_spk')) for f, t in corpus.items() if 'unknown_unspent_spk' in t]
    print('[4] corpus files mentioning unknown_unspent_spk:', hits)
    role_rule = []
    for f, t in corpus.items():
        for para in t.split('\n'):
            if 'unknown_unspent_spk' in para and ('ORIGIN_STATUS_INCOMPLETE' in para) and ('role' in para and ('link.grant' in para or 'role key' in para)):
                if 'aborted' not in para:
                    role_rule.append(f)
    print('    paragraphs tying unknown_unspent_spk + role key to ORIGIN_STATUS_INCOMPLETE:', role_rule or 'none')
    b2json = [b for b in r['inputs']['origin_bundle']['recovery_bindings'] if b['registration']['txid'] == ur['txid']][0]
    pol = b2json['owner_policy']
    compiled = C.compile_policy(pol)[1].hex()
    owner_x = pol['pk'][2:]
    grant = vr['link']['grant']
    disjoint = owner_x != grant
    print('[5] final B_2 JSON owner_policy=%s compiles to trailing spk: %s; owner x-only %s.. vs link.grant %s.. -> disjoint=%s'
          % (pol['kind'], compiled == tr, owner_x[:16], grant[:16], disjoint))
    kch = k['inputs']['chain']
    ktargets = []
    for txid, tx in kch['txs'].items():
        for o in (tx.get('outputs') or {}).values():
            s = o.get('script_pubkey_hex', '')
            if s.startswith('6a05534c4e4b0c') and txid != k['inputs']['origin_bundle'].get('name_binding_txid'):
                d = C.decode_slnk(bytes.fromhex(s))
                ktargets.append((d['target_reg_txid'], d['target_reg_txid'] in kch['txs'], d['target_reg_txid'] in (kch.get('absent_txids') or [])))
    print('[6] control %s recovery targets (txid, in_txs, in_absent_txids): %s' % (CTRL, [(t[:12], i, b) for t, i, b in ktargets]))
    ctrl_ok = k['expected_verdict'] == 'ADMIT_WARD' and any(not i and not b for _, i, b in ktargets)
    confirmed = (ok and same_target and tx_ok and disjoint and compiled == tr and not role_rule and ctrl_ok
                 and not cats['other'] and cats['target_value'] == 1
                 and (a['expected_verdict'], r['expected_verdict'], r['expected_refusal']) == ('ADMIT_WARD', 'REFUSE', 'ORIGIN_STATUS_INCOMPLETE'))
    if confirmed:
        print('RESULT: CONFIRMED REFUSE/ORIGIN_STATUS_INCOMPLETE of %s is not derivable: the only deltas vs the ADMIT_WARD sibling are an extra '
              'link.grant key (disjoint from the disclosed owner key; no rule ties it to unknown_unspent_spk) and non-materialized target txs '
              '(not a fail-closed trigger, cf. ADMIT_WARD %s); text-following promotion yields ADMIT_WARD' % (REFUSE, CTRL))
        return 0
    print('RESULT: NOT-CONFIRMED anchors=%s same_target=%s tx=%s disjoint=%s role_rule=%s ctrl=%s other=%s' % (ok, same_target, tx_ok, disjoint, role_rule, ctrl_ok, cats['other'][:3]))
    return 1


if __name__ == '__main__':
    run(main)

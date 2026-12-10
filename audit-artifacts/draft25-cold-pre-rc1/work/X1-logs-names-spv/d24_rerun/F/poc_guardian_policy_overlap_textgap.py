"""F-05 PoC: D24-FIX-09 (R23-3 F-20 #3) "two guardian slots MUST NOT share link.grant policy pubkeys" exists only in
the reference (seallink_verifier.py verify_ward_approvals: seen_guardian_policy_pks -> GUARDIAN_INACTIVE).

SPEC-04:86 / :104 (Pass 1) require pairwise-distinct guardian names, distinct registration outpoints and pairwise
disjoint *verifying signer keys* (`entry.signatures.sigs[].pk`). Nothing forbids two guardians whose link.grant
policies merely contain a common key that neither approval uses.

Fixture: d20-quorum-ceil-1of2-of-3-2-approvals-admit (slot 1 = id/parent-a signs with g1, slot 2 = id/ceil-1of2-of-3-g2
signs with g2). We change ONLY guardian 2's link.grant (both confirmed values) to a dormant pin {"p": H(P2)} with
P2 = 1-of-2 {g1, g2} and present P2 as approval 2's `signatures.policy` (its signature by g2 is untouched).
Signer keys stay {g1} vs {g2} (disjoint). Control: P2' = 1-of-2 {g2, X} with X used by no slot.
"""
import copy
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

sl = F.sl
CID = 'd20-quorum-ceil-1of2-of-3-2-approvals-admit'
G2 = 'id/ceil-1of2-of-3-g2'
G2_KEY = '6a738f4df735527a0241636d19923e45ba2ec1da157604a3b7ccc837b1fd5b76'


def policy_hash(pol):
    return sl.sha256(sl.jcs_encode(pol)).hex()


def variant(pol2):
    c = F.case(CID)
    ch = c['inputs']['chain']
    for u in ch['names'][G2]['updates']:
        p = sl.parse_name_output_raw(bytes.fromhex(u['output_script_hex']))
        val = {'link': {'grant': {'p': policy_hash(pol2)}}}
        spk = bytes.fromhex(p['trailing_script_pubkey'])
        if u['op'] == 'NAME_FIRSTUPDATE':
            new = sl.encode_name_output('NAME_FIRSTUPDATE', spk, name=p['name_bytes'], rand=p['rand_bytes'],
                                        value=sl.jcs_encode(val))
        else:
            new = sl.encode_name_output('NAME_UPDATE', spk, name=p['name_bytes'], value=sl.jcs_encode(val))
        old = u['output_script_hex']
        u['output_script_hex'] = new.hex()
        tx = ch['txs'].get(u['txid'])
        if tx:
            for o in tx.get('outputs', {}).values():
                if o.get('script_pubkey_hex') == old:
                    o['script_pubkey_hex'] = new.hex()
    for g in c['inputs']['assent']['guardian_approvals']:
        if g['guardian_name'] == G2:
            g['signatures']['policy'] = copy.deepcopy(pol2)
    # guardian 2's incoming-guardian assent (origin_bundle.guardian_assents) is verified against the same link.grant:
    # re-point every SignatureSet whose policy is guardian 2's old 1-of-1 key to P2 (signatures by g2 unchanged).
    g2_old = {'m': 1, 'pks': [G2_KEY]}

    def fix(o):
        if isinstance(o, dict):
            if o.get('policy') == g2_old and isinstance(o.get('sigs'), list):
                o['policy'] = copy.deepcopy(pol2)
            for v in o.values():
                fix(v)
        elif isinstance(o, list):
            for v in o:
                fix(v)
    fix(c['inputs']['origin_bundle'])
    return c


try:
    spec04 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read().split('\n')
    t86 = 'all verifying signer public keys (`sigs[].pk`) MUST be pairwise disjoint across approving slots' in spec04[85]
    t104 = 'all verifying signing public keys (`entry.signatures.sigs[].pk`) are pairwise disjoint across slots' in spec04[103]
    full = '\n'.join(spec04)
    policy_overlap_rule = ('policy pubkeys' in full) or ('overlapping `link.grant`' in full) or ('share any `link.grant` policy key' in full)
    print('SPEC-04:86 signer-key disjointness:', t86, '| SPEC-04:104 Pass-1 signer-key disjointness:', t104,
          '| any SPEC-04 rule on overlapping link.grant policy keys:', policy_overlap_rule)
    base = F.case(CID)
    appr = {g['guardian_name']: g for g in base['inputs']['assent']['guardian_approvals']}
    g1 = appr['id/parent-a']['signatures']['policy']['pks'][0]
    g2 = appr[G2]['signatures']['policy']['pks'][0]
    x_unused = '557db418214902c0e2633f90b4182115ea298d32ebc1fdf1c44867e9d8dd9327'  # g3's key; g3 does not approve here
    p_overlap = {'m': 1, 'pks': sorted([g1, g2])}
    p_control = {'m': 1, 'pks': sorted([g2, x_unused])}
    r_base = F.run(base)
    r_control = F.run(variant(p_control))
    r_overlap = F.run(variant(p_overlap))
    print('published fixture (signers g1 | g2)                         ->', r_base)
    print('control: guardian-2 policy 1-of-2 {g2, X(unused by slots)}   ->', r_control)
    print('overlap: guardian-2 policy 1-of-2 {g1, g2}; signers still g1|g2 ->', r_overlap)
    confirmed = (t86 and t104 and not policy_overlap_rule and r_base == ('ADMIT', None)
                 and r_control == ('ADMIT', None) and r_overlap == ('REFUSE', 'GUARDIAN_INACTIVE'))
    F.finish(confirmed, 'reference refuses GUARDIAN_INACTIVE on overlapping guardian link.grant policy keys although '
             'the signer keys are disjoint; SPEC-04:86/:104 only require disjoint sigs[].pk -> text-derived ADMIT'
             if confirmed else 'behaviour differs')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)

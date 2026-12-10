"""F-04 PoC: D24-FIX-09 (R23-3 F-16) "unknown pre-trigger SPK" emancipation rule exists only in the reference.

SPEC-04:193 (State 4) requires the emancipated owner_policy to share zero x-coordinates with "any pre-trigger guardian
update ... or childhood 0x0c owner policy (GUARDIAN_TRANSFER_PENDING if any x-coordinate overlaps)". No normative text
says what to do when such an update's owner_policy is `unknown_unspent_spk` (an unspent P2WSH whose script is hidden):
the only unknown_unspent_spk fail-closed rules are SPEC-04:209 / SPEC-03:43 (0x0c *target* publishing role keys).
The reference returns ORIGIN_STATUS_INCOMPLETE (seallink_verifier.py `unknown_pre_trigger_spk`), a text-literal
verifier extracts no keys from the hidden policy and emancipates.

Fixture: d14-b10-emancipation-majority-exact-time-boundary-admit (post-majority 0x0c emancipation to adult key K_a).
We append ONE pre-trigger B_1 (id/child-leo) owner-authored transfer by the guardians to a fresh 2-of-3 P2WSH that
CONTAINS K_a, and vary only how the observer labels that still-unspent output.
"""
import copy
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

CID = 'd14-b10-emancipation-majority-exact-time-boundary-admit'


def h32(s):
    return hashlib.sha256(s.encode()).hexdigest()


try:
    spec04 = open('spec/SPEC-04-origin-and-guardianship.md', encoding='utf-8').read()
    norm = ''.join(open(p, encoding='utf-8').read() for p in (
        'spec/SPEC-02-ledger-and-names.md', 'spec/SPEC-03-identity-and-custody.md',
        'spec/SPEC-04-origin-and-guardianship.md', 'vectors/RUNNERS.md'))
    has_pretrigger_rule = 'any pre-trigger guardian update' in spec04
    # every normative mention of unknown_unspent_spk near "pre-trigger"/"emancipat" (expect none)
    import re
    unk_ctx = [m.start() for m in re.finditer('unknown_unspent_spk', norm)]
    pretrigger_unknown_rule = any(('pre-trigger' in norm[max(0, i - 600):i + 600]) or ('emancipat' in norm[max(0, i - 600):i + 600]) for i in unk_ctx)
    print('SPEC-04 State-4 disjointness rule present:', has_pretrigger_rule,
          '| any normative unknown_unspent_spk rule near pre-trigger/emancipation text:', pretrigger_unknown_rule)

    base = F.case(CID)
    ch0 = base['inputs']['chain']
    adult_pk = ch0['names']['id/child-em-b3']['updates'][0]['owner_policy']['pk']
    b1_ups = ch0['names']['id/child-leo']['updates']
    guardian_pol = b1_ups[-1]['owner_policy']
    other_pks = sorted({ch0['names']['id/civil-registry']['updates'][0]['owner_policy']['pk'],
                        ch0['names']['id/parent-a']['updates'][0]['owner_policy']['pk']})
    hidden_with_adult = {'kind': 'multisig', 'm': 2, 'pks': sorted(other_pks + [adult_pk])}
    # a disjoint control policy: reuse two guardian keys + civil registry key, never K_a
    disjoint_pol = {'kind': 'multisig', 'm': 2, 'pks': sorted(set(guardian_pol['pks'][:2] + other_pks[:1]))}

    def variant(label_pol):
        c = F.case(CID)
        ch = c['inputs']['chain']
        ups = ch['names']['id/child-leo']['updates']
        last = ups[-1]
        txid = h32('f04-b1-guardian-transfer')
        bh = h32('f04-b1-guardian-transfer-block')
        hgt = last['confirmed_height'] + 5   # 749020: pre-trigger, before the childhood 0x0c at 749100
        ch['blocks'][bh] = hgt
        ups.append({'block_hash': bh, 'block_time': last['block_time'] + 5, 'confirmed_height': hgt,
                    'op': 'NAME_UPDATE', 'output_script_hex': last['output_script_hex'], 'owner_policy': label_pol,
                    'prev_input': {'sighash_bytes': [1, 1], 'txid': last['txid'], 'vout': last['vout'],
                                   'witness_policy': guardian_pol},
                    'txid': txid, 'vout': 0})
        if last['txid'] in ch['txs']:
            ch['txs'][last['txid']]['outputs'].setdefault(str(last['vout']), {})['spent_by_txid'] = txid
        return F.run(c)

    spk_hidden = F.sl.compile_script_policy(hidden_with_adult)[0].hex()
    r_base = F.run(F.case(CID))
    r_disjoint = variant(disjoint_pol)
    r_known_overlap = variant(hidden_with_adult)
    r_unknown = variant({'kind': 'unknown_unspent_spk', 'spk_hex': spk_hidden})
    print('adult key K_a =', adult_pk[:18] + '...', '| hidden P2WSH contains K_a:', adult_pk in hidden_with_adult['pks'])
    print('published fixture                                   ->', r_base)
    print('+ pre-trigger transfer to KNOWN disjoint 2-of-3        ->', r_disjoint)
    print('+ pre-trigger transfer to KNOWN 2-of-3 containing K_a  ->', r_known_overlap)
    print('+ same output labelled unknown_unspent_spk (unspent)   ->', r_unknown)
    confirmed = (
        has_pretrigger_rule and not pretrigger_unknown_rule
        and r_base == ('ADMIT_AUTONOMOUS', None)
        and r_disjoint == ('ADMIT_AUTONOMOUS', None)
        and r_known_overlap == ('REFUSE', 'GUARDIAN_TRANSFER_PENDING')
        and r_unknown == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
    )
    F.finish(confirmed, 'reference fail-closes the hidden pre-trigger policy (ORIGIN_STATUS_INCOMPLETE) by a rule with '
             'no normative text; a text-literal verifier extracts zero x-coordinates from unknown_unspent_spk and '
             'emancipates to a key the guardians hold (the known-policy control is GUARDIAN_TRANSFER_PENDING)'
             if confirmed else 'behaviour differs')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)

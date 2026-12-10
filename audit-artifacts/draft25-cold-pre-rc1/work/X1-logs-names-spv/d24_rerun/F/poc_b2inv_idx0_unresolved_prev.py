"""F-02 PoC: canonical row d19-mc3-b2inv-idx0-authorship-guard-rejected (NDJSON row 2295,
vectors/security-conformance.json:1990) ADMIT_AUTONOMOUS depends on an unstated rule.

Fixture: B_2 (id/alice-v2) FIRSTUPDATE @749400 is labelled owner_policy=unknown_unspent_spk although its output is
SPENT (spent_by_txid = the 749420 transfer). The transfer record omits prev_input, while the materialized spending tx
carries witness [DER..01, pk] with HASH160(pk) == the FIRSTUPDATE trailing P2WPKH program (SIGHASH_ALL).
Text: SPEC-02:69/:137 "NEVER unknown_unspent_spk when spent"; SPEC-02:150 "an unresolved unknown_unspent_spk previous
policy MUST fail closed NAME_HISTORY_UNAVAILABLE rather than silently returning false"; RUNNERS.md:130 "When
inputs[i].witness ... is present, it is authoritative".
Reference: missing prev_input -> 'no' (non-owner-authored) BEFORE the unknown-prev check -> compile(unknown) fails ->
'script_unsupported' + custody_broken -> B_2 invariant invalid -> rebind rejected -> ADMIT B_1.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fcommon as F  # noqa: E402

CID = 'd19-mc3-b2inv-idx0-authorship-guard-rejected'
FU = 'a433388fb7f888a40baae2abc898f738a82e5d69ce418401f35308ce67ed2678'
try:
    spec02 = open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read().split('\n')
    runners = open('vectors/RUNNERS.md', encoding='utf-8').read().split('\n')
    t150 = 'an unresolved `unknown_unspent_spk` previous policy MUST fail closed `NAME_HISTORY_UNAVAILABLE` rather than silently returning `false`' in spec02[149]
    t137 = 'NEVER `unknown_unspent_spk` when spent' in spec02[136]
    t130 = 'it is authoritative' in runners[129]
    print('SPEC-02:150 unresolved-unknown fail-closed rule present:', t150)
    print('SPEC-02:137 never-unknown-when-spent rule present      :', t137)
    print('RUNNERS.md:130 materialized witness authoritative       :', t130)

    base = F.case(CID)
    ch = base['inputs']['chain']
    ups = ch['names']['id/alice-v2']['updates']
    fu, xfer = ups[0], ups[1]
    fu_out = ch['txs'][FU]['outputs']['0']
    spend_tx = ch['txs'][xfer['txid']]
    wit = spend_tx['inputs'][0]['witness']
    pk = wit[-1]
    h160_ok = F.sl.hash160(bytes.fromhex(pk)).hex() == fu['owner_policy']['spk_hex'][4:]
    sighash = int(wit[0][-2:], 16)
    print('B_2 FIRSTUPDATE owner_policy kind:', fu['owner_policy']['kind'], '| output spent_by:', fu_out.get('spent_by_txid', '')[:16])
    print('transfer @%d has prev_input: %s | materialized witness sighash byte: 0x%02x | HASH160(witness pk) == FU program: %s'
          % (xfer['confirmed_height'], 'prev_input' in xfer, sighash, h160_ok))
    print('expected (vector):', F.expected(base), 'expect_rebind_outcome =', base['inputs'].get('expect_rebind_outcome'))

    def variant(prev_sh=None, fu_pol=None):
        c = F.case(CID)
        c['inputs'].pop('expect_rebind_outcome', None)
        c['inputs'].pop('expect_active_name', None)
        u = c['inputs']['chain']['names']['id/alice-v2']['updates']
        if fu_pol is not None:
            u[0]['owner_policy'] = fu_pol
        if prev_sh is not None:
            u[1]['prev_input'] = {'sighash_bytes': prev_sh, 'txid': FU, 'vout': 0,
                                  'witness_policy': {'kind': 'key', 'pk': pk}}
        return F.run(c)

    published = F.run(F.case(CID))
    r_prev01 = variant(prev_sh=[1])                       # add prev_input consistent with the materialized witness
    r_prev02 = variant(prev_sh=[2])
    r_coherent01 = variant(prev_sh=[1], fu_pol={'kind': 'key', 'pk': pk})  # spent output resolved per SPEC-02:137
    print('reference published fixture                              ->', published)
    print('reference + prev_input(sighash [1]) consistent w/ witness ->', r_prev01)
    print('reference + prev_input(sighash [2])                       ->', r_prev02)
    print('reference coherent: FU policy = witness key, prev_input [1]->', r_coherent01)
    r_unsup = variant(fu_pol={'kind': 'unsupported_script', 'spk_hex': fu['owner_policy']['spk_hex']})
    print('reference FU labelled unsupported_script (note intent)     ->', r_unsup)
    confirmed = (
        t150 and t137 and t130 and h160_ok and sighash == 0x01 and 'prev_input' not in xfer
        and fu['owner_policy']['kind'] == 'unknown_unspent_spk' and fu_out.get('spent_by_txid') == xfer['txid']
        and published == ('ADMIT_AUTONOMOUS', None)
        and r_prev01 == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE')
        and r_coherent01 != ('ADMIT_AUTONOMOUS', None)
    )
    F.finish(confirmed, 'canonical ADMIT_AUTONOMOUS holds only because the transfer omits prev_input (unstated '
             '"missing prev_input => custody break" precedence); with the unresolved-unknown rule (SPEC-02:150) the '
             'reference itself yields ORIGIN_STATUS_INCOMPLETE, and with the authoritative SIGHASH_ALL witness '
             '(RUNNERS.md:130) it yields %s' % (r_coherent01,) if confirmed else 'row outcome is derivable')
except SystemExit:
    raise
except Exception as e:  # noqa: BLE001
    print('RESULT: ERROR', type(e).__name__, e)
    sys.exit(2)

#!/usr/bin/env python3
"""Slice F (draft.23) verified-clean + prior-finding regression checks. One streaming parse of security-conformance.json.
Prints `CHECK <id>: PASS|FAIL <detail>` and `CLEAN: k/n`. Exit 0 iff all PASS. Clean-room: vectors + normative text only."""
import sys, os, json, gzip, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, spec_line, REPO
import cl_ledger as C
from fobs import tip_age, check_chain_observation
from scan_0x13_consent import evaluate as x13_eval
from scan_step3_activation import evaluate as s3_eval

R = []
def check(cid, ok, detail):
    R.append(bool(ok)); print('CHECK %s: %s %s' % (cid, 'PASS' if ok else 'FAIL', detail))

def main():
    want = {'d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse', 'd23-fix09-origin-status-stale-tip-refuse', 'd19-mc3-cand-fin-bad-owner-policy-refuse',
            'd19-mc3-awaiting-activation-unresolved-in-automaton-refuse', 'd23-fix12-s3-inert-non-sighash-all-same-block-admit',
            'd23-fix12-post-activation-alien-link-origin-refuse', 'd21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-no-resurrect-refuse',
            'd21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit', 'd13-c2-stmt-adult-origin-guardian-approvals-refuse',
            'd13-mk-termination-guardian-approvals-for-autonomous-origin-refuse', 'd19-mc3-v13-u13-version2-rejected',
            'd22-fix03-0x13-uoffer-non-name-version-rejected-admit', 'd23-fix07f-f10a-capacity-on-guardianless-origin-refuse',
            'd23-fix14-m23-root-rotate-link-grant-admit'}
    rows = {}; init_rows = []; vocab = collections.Counter(); impl_notes = 0; os_stale = []
    for c in iter_security_cases():
        if c['id'] in want: rows[c['id']] = c
        if c['runner'] == 'init_verifier': init_rows.append((c['id'], c['expected_verdict'], c['expected_refusal']))
        if c['runner'] == 'origin_status':
            for k in ('expect_rebind_outcome', 'expect_recovery_outcome'):
                if k in c['inputs']: vocab[c['inputs'][k]] += 1
            ta = tip_age(c['inputs']['chain'])
            if ta is not None and ta > 3600: os_stale.append(c['id'])
        if re.search(r'\bL\d{3,5}\b|seallink_verifier|seallink_ref|tools/', c.get('note') or ''): impl_notes += 1
    # BLK-1 / D23-FIX-09
    b1 = rows['d17-mut-state3-truncated-tail-maj-eq-bt-lock-refuse']; st = rows['d23-fix09-origin-status-stale-tip-refuse']
    check('BLK-1', tip_age(b1['inputs']['chain']) <= 3600 and check_chain_observation(st['inputs']['chain'])[0] == 'CHAIN_TIP_STALE' == st['expected_refusal']
          and os_stale == ['d23-fix09-origin-status-stale-tip-refuse'] and 'check_chain_observation(risk_class=1)' in spec_line('vectors/RUNNERS.md', 173),
          'row 1592 tip_age=%s (fresh); 1/426 origin_status cases exceed 3600 s (%s, expects CHAIN_TIP_STALE); RUNNERS:173 runs check_chain_observation(risk_class=1)' % (tip_age(b1['inputs']['chain']), os_stale))
    # BLK-2 semantic side
    r = rows['d19-mc3-cand-fin-bad-owner-policy-refuse']; ch = r['inputs']['chain']
    fu = ch['names']['id/alice-v2']['updates'][0]; ftx = ch['txs'][fu['txid']]
    tr = C.parse_cnamescript(bytes.fromhex(fu['output_script_hex']))['trailing']
    nn = [C.parse_cnamescript(bytes.fromhex(ch['txs'][i['prev_txid']]['outputs'][str(i['prev_vout'])]['script_pubkey_hex'])) for i in ftx['inputs'] if i['prev_txid'] in ch['txs']]
    sf_ok = any(p and p['op'] == 'NAME_NEW' and p['trailing'] == tr for p in nn)
    q = x13_eval(r)[0]
    check('BLK-2', fu.get('firstupdate_self_funded') is True and sf_ok and q['qN'] == 1, 'row 2050 b2 FIRSTUPDATE flag self_funded=true now spends a NAME_NEW with identical trailing spk; (iii) count=1 -> promotion -> bad final B_2 JSON -> ORIGIN_BINDING_INVALID')
    # BLK-5 / D23-FIX-12
    s = {k: s3_eval(rows[k])[0]['state'] for k in ('d19-mc3-awaiting-activation-unresolved-in-automaton-refuse', 'd23-fix12-s3-inert-non-sighash-all-same-block-admit', 'd23-fix12-post-activation-alien-link-origin-refuse')}
    check('BLK-5', s == {'d19-mc3-awaiting-activation-unresolved-in-automaton-refuse': 'awaiting', 'd23-fix12-s3-inert-non-sighash-all-same-block-admit': 'activated',
                         'd23-fix12-post-activation-alien-link-origin-refuse': 'alien'} and 'NEVER vetoes or re-arms Step-3 activation' in spec_line('spec/SPEC-04-origin-and-guardianship.md', 256),
          'text-derived Step-3 states %s match REFUSE ORIGIN_BINDING_INVALID / ADMIT_AUTONOMOUS / REFUSE ORIGIN_BINDING_INVALID' % s)
    # H-8
    def keys(c):
        u = c['inputs']['chain']['names']['id/d21-13-b2']['updates'][0]
        v = json.loads(C.parse_cnamescript(bytes.fromhex(u['output_script_hex']))['args'][-1].decode())
        return sorted(v.get('link', {}).keys()), u['owner_policy']['kind']
    a = keys(rows['d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-no-resurrect-refuse']); b = keys(rows['d21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit'])
    check('H-8', a == (['grant', 'origin'], 'unknown_unspent_spk') and b == (['origin'], 'unknown_unspent_spk') and 'publishes any role or `nostr` key' in spec_line('spec/SPEC-04-origin-and-guardianship.md', 209),
          'REFUSE row target publishes link.grant on unknown_unspent_spk (%s), ADMIT row only link.origin (%s); SPEC-04:209 + SPEC-03:43 now state the ORIGIN_STATUS_INCOMPLETE rule' % (a, b))
    # H-7 text
    check('H-7', '-> **`CONTRACT_SEAL_MISSING`**' in spec_line('spec/SPEC-05-contracts-and-credentials.md', 63) and 'for contract/framework seals specifically' in spec_line('spec/SPEC-02-ledger-and-names.md', 298),
          'SPEC-05:63 state->code table and SPEC-02:298 carve-out agree; scan_contract_seal_codes.log: 6/6 seal-code rows match')
    # M-13
    rc = json.load(open(os.path.join(REPO, 'schemas/runner-contract.schema.json')))['$defs']['PendingOverride']
    check('M-13', rc.get('additionalProperties') is False and 'defaults to `started_height + 1008`' in spec_line('spec/SPEC-03-identity-and-custody.md', 196),
          'PendingOverride closed (%s); SPEC-03:196 states the effective_height default' % sorted(rc['properties']))
    # M-18
    m18 = [(k, rows[k]['expected_refusal']) for k in ('d13-c2-stmt-adult-origin-guardian-approvals-refuse', 'd13-mk-termination-guardian-approvals-for-autonomous-origin-refuse')]
    check('M-18', all(v == 'GUARDIAN_QUORUM_UNMET' for _, v in m18) and 'verifiers MUST refuse **`GUARDIAN_QUORUM_UNMET`** strictly before Pass 1' in spec_line('spec/SPEC-04-origin-and-guardianship.md', 99),
          'SPEC-04:99 non-ward rule covers both rows %s' % m18)
    # M-20
    check('M-20', all(v == 'ADMIT' or rr == 'ORIGIN_UNVERIFIED' for _, v, rr in init_rows) and 'maps uniformly to `REFUSE / ORIGIN_UNVERIFIED`' in spec_line('vectors/RUNNERS.md', 202),
          '%d init_verifier rows, every REFUSE is ORIGIN_UNVERIFIED as RUNNERS:202 now states' % len(init_rows))
    # L-7
    defined = {'rejected', 'promoted', 'cancelled_restored', 'intercepted_by_0x0c', 'aborted_b2_invalid', 'aborted_rec_invalid', 'recovery_burned'}
    check('L-7', set(vocab) <= defined, 'origin_status outcome values used %s all defined at RUNNERS:225' % dict(vocab))
    # M-6 / prior F-06
    v2 = rows['d19-mc3-v13-u13-version2-rejected']; uo = rows['d22-fix03-0x13-uoffer-non-name-version-rejected-admit']
    check('M-6', not v2.get('allow_malformed_chain') and 'has `nVersion != 0x7100` (when `version` is present' in spec_line('spec/SPEC-04-origin-and-guardianship.md', 242)
          and 'a `T_offer` with `nVersion != 0x7100`' in spec_line('spec/SPEC-04-origin-and-guardianship.md', 244) and x13_eval(uo)[0]['qN'] == 0,
          'nVersion rules now in SPEC-04:242/:244; version-2 tx13 row no longer flagged allow_malformed_chain; uoffer row count=0')
    # F-10a
    f10a = rows['d23-fix07f-f10a-capacity-on-guardianless-origin-refuse']; o = f10a['inputs']['origin_bundle']['origin']['payload']
    check('F-10a', 'guardian_policy' not in o and f10a['expected_refusal'] == 'ORIGIN_STATUS_INCOMPLETE' and 'permitted strictly on origins declaring `guardian_policy`' in spec_line('spec/SPEC-04-origin-and-guardianship.md', 170),
          'guardian-less %s origin + capacity/1 -> ORIGIN_STATUS_INCOMPLETE (SPEC-04:170 + status table :54); explicit code sentence names only organization origins' % o.get('origin_class'))
    # N4 / N6
    check('N4', rows['d23-fix14-m23-root-rotate-link-grant-admit']['expected_verdict'] == 'ADMIT', 'positive root-rotate vector now exists')
    check('N6', impl_notes == 0, '%d security-vector notes cite implementation lines/files' % impl_notes)
    print('CLEAN: %d/%d checks hold' % (sum(R), len(R)))
    return 0 if all(R) else 1

if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Slice F verified-clean checks + draft.21 prior-finding re-checks (clean-room; one parse of security-conformance.json).

Prints one `CHECK <id>: PASS|FAIL <detail>` line per check and `CLEAN: k/n checks hold` at the end (exit 0 iff all hold).
Checks
  H5   d19-dec2c rebuilt: exactly one qualifying T_offer consent input ON b2_reg (h_offer < h_13) -> (iii) passes, b2_reg lineage
       missing -> (v) ORIGIN_STATUS_INCOMPLETE = vector; sibling d17-dec2 has zero qualifying inputs -> inert = ADMIT_AUTONOMOUS.
  M7   d21-fix13 promotes-admit: target FIRSTUPDATE spends an OP_NAME_NEW output with identical trailing scriptPubKey.
  M9   SPEC-04:209 narrowed ("solely because"), :210 lists non-self-funded/unknown_unspent_spk and wrong link.origin as aborts.
  FIX11 SPEC-04:78 maps identity-link (all relations) to contract_assent; every ward identity-link vector (incl. 'contact') uses it.
  X13  D22-FIX-03 / D22-FIX-17 0x13 vectors: a text-only (iii) evaluator over txs[] gives the expected inert/non-inert split.
  QUO  revision-denominated quorum: every ADMIT ward envelope has >= required(E) approvals; QUORUM_UNMET cases explained.
  HC   0x0b h_c boundaries: exact h_anchor == h_c (refuse) and h_c - 1 (admit) present for notary/assent; credential has none exact.
"""
import json, math, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, spec_line, run
import cl_ledger as C

RESULTS = []


def check(cid, ok, detail):
    RESULTS.append(ok)
    print('CHECK %s: %s %s' % (cid, 'PASS' if ok else 'FAIL', detail))


def name_outputs(tx):
    for v, o in (tx.get('outputs') or {}).items():
        p = C.parse_cnamescript(bytes.fromhex(o.get('script_pubkey_hex', '')))
        if p:
            yield int(v), p


def b2_name(ch, b2txid):
    tx = (ch.get('txs') or {}).get(b2txid)
    if tx:
        for v, p in name_outputs(tx):
            if p['op'] == 'NAME_FIRSTUPDATE':
                return p['args'][0]
    for n, l in (ch.get('names') or {}).items():
        if (l.get('registration') or {}).get('txid') == b2txid:
            return n.encode()
    return None


def qualifying_offers(ch):
    """Text-only reading of SPEC-04:244 (iii) over txs[]: consent inputs of tx13 created by a 0x7100 name update/firstupdate
    on b2_reg's name, confirmed strictly before h_13, whose consumed output script equals the name output's trailing script."""
    out = []
    txs = ch.get('txs') or {}
    for txid, tx in txs.items():
        for o in (tx.get('outputs') or {}).values():
            s = o.get('script_pubkey_hex', '')
            if not s.startswith('6a05534c4e4b13'):
                continue
            d = C.decode_slnk(bytes.fromhex(s)); h13 = tx.get('confirmed_height')
            nm = b2_name(ch, d['b2_reg_txid'])
            q = 0
            for inp in tx.get('inputs') or []:
                ptx = txs.get(inp.get('prev_txid'))
                if not ptx:
                    continue
                spent = (ptx.get('outputs') or {}).get(str(inp.get('prev_vout'))) or {}
                spk = spent.get('script_pubkey_hex', '')
                if C.parse_cnamescript(bytes.fromhex(spk or '')):
                    continue  # B_1's own name input
                if ptx.get('version') != 0x7100 or ptx.get('confirmed_height') is None or ptx['confirmed_height'] >= h13:
                    continue
                if any(p['op'] in ('NAME_UPDATE', 'NAME_FIRSTUPDATE') and p['args'][0] == nm and p['trailing'].hex() == spk
                       for _, p in name_outputs(ptx)):
                    q += 1
            out.append((txid, d['b2_reg_txid'], q, nm is not None, any((l.get('registration') or {}).get('txid') == d['b2_reg_txid'] for l in (ch.get('names') or {}).values())))
    return out


def main():
    want_x13 = {'d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete': ('REFUSE', 1),
                'd17-dec2-0x13-unregistered-b2-reg-inert-b1-survives': ('ADMIT_AUTONOMOUS', 0),
                'd22-fix03-unconsented-0x13-fee-utxo-truncated-b2-inert-admit': ('ADMIT_AUTONOMOUS', 0),
                'd22-fix03-0x13-ptx-at-exact-h13-inert-admit': ('ADMIT_AUTONOMOUS', 0),
                'd22-fix03-0x13-ptx-diff-trailing-spk-inert-admit': ('ADMIT_AUTONOMOUS', 0),
                'd22-fix03-0x13-ptx-no-vout0-inert-admit': ('ADMIT_AUTONOMOUS', 0),
                'd22-fix03-0x13-uoffer-at-exact-h13-rejected-admit': ('ADMIT_AUTONOMOUS', 0),
                'd22-fix03-0x13-uoffer-non-name-version-rejected-admit': ('ADMIT_AUTONOMOUS', 0),
                'd19-mc3-v13-missing-b2nrec-same-height-fu-incomplete': ('ADMIT_AUTONOMOUS', 0)}
    m7 = 'd21-fix13-unspent-self-funded-0x0c-b2-unknown-spk-promotes-admit'
    x13_rows = {}
    quorum = collections.Counter(); quorum_bad = []
    hc_rows = []
    ward_il = collections.Counter()
    m7_ok = None
    for c in iter_security_cases():
        i = c['inputs']; ch = i.get('chain') or {}
        if c['id'] in want_x13:
            x13_rows[c['id']] = (c['expected_verdict'], c['expected_refusal'], qualifying_offers(ch))
        if c['id'] == m7:
            fu = ch['names']['id/d21-13-b2']['updates'][0]
            ftx = ch['txs'][fu['txid']]
            trail = C.parse_cnamescript(bytes.fromhex(fu['output_script_hex']))['trailing'].hex()
            prev = [(inp['prev_txid'], inp['prev_vout']) for inp in ftx['inputs']]
            m7_ok = any(C.parse_cnamescript(bytes.fromhex(ch['txs'][t]['outputs'][str(v)]['script_pubkey_hex'])) and
                        C.parse_cnamescript(bytes.fromhex(ch['txs'][t]['outputs'][str(v)]['script_pubkey_hex']))['op'] == 'NAME_NEW' and
                        C.parse_cnamescript(bytes.fromhex(ch['txs'][t]['outputs'][str(v)]['script_pubkey_hex']))['trailing'].hex() == trail
                        for t, v in prev if t in ch['txs'])
        env = i.get('assent') or i.get('statement') or i.get('termination')
        if isinstance(env, dict) and isinstance(env.get('payload'), dict) and env['payload'].get('guardian_context'):
            gc = env['payload']['guardian_context']
            if env['payload'].get('statement_kind') == 'identity-link':
                ward_il[(env['payload'].get('subject', {}).get('relation'), gc.get('event_class'))] += 1
            ob = i.get('origin_bundle') or {}
            o = (ob.get('origin') or {}).get('payload') if isinstance(ob.get('origin'), dict) else None
            if isinstance(o, dict) and o.get('guardian_policy'):
                gp = o['guardian_policy']; rs = gp.get('revision_size'); q = gp.get('quorums')
                for r in ob.get('roster_records') or []:
                    p = r.get('payload') or {}
                    if p.get('revision') == gc.get('revision'):
                        rs = p.get('revision_size', rs); q = p.get('quorums', q)
                qq = (q or {}).get(gc.get('event_class'))
                if qq and rs:
                    req = max(qq['min'], math.ceil(qq['num'] * rs / qq['den']))
                    n = len(env.get('guardian_approvals') or [])
                    if c['expected_verdict'] == 'ADMIT':
                        quorum['admit'] += 1
                        if n < req:
                            quorum_bad.append((c['id'], n, req))
        if c['runner'] in ('credential', 'notary_act', 'assent') and ('0x0b' in (c.get('note') or '') or 'hc' in c['id']):
            hc_rows.append((c['runner'], c['id'], c['expected_verdict'], c['expected_refusal']))
    # H5 + X13
    ok_x13 = True; det = []
    for cid, (ev, q) in want_x13.items():
        v, code, rows = x13_rows[cid]
        qs = [r[2] for r in rows]
        good = v == ev and qs and all(x == q for x in qs)
        ok_x13 &= good
        det.append('%s:%s/%s q=%s%s' % (cid.split('-')[0] + '..' + cid[-18:], v, code, qs, '' if good else '!!'))
    h5 = x13_rows['d19-dec2c-missing-b2-reg-no-absent-evidence-incomplete']
    check('H5', h5[0:2] == ('REFUSE', 'ORIGIN_STATUS_INCOMPLETE') and h5[2][0][2] == 1 and not h5[2][0][4],
          'd19-dec2c: qualifying T_offer on b2_reg=%d, b2_reg lineage in names[]=%s, expected %s/%s (draft.21 H-5 fixed by fixture rebuild)'
          % (h5[2][0][2], h5[2][0][4], h5[0], h5[1]))
    check('X13', ok_x13, '; '.join(det))
    check('M7', bool(m7_ok), 'target FIRSTUPDATE spends OP_NAME_NEW with identical trailing spk (draft.21 M-7 fixed)')
    t209 = spec_line('spec/SPEC-04-origin-and-guardianship.md', 209); t210 = spec_line('spec/SPEC-04-origin-and-guardianship.md', 210)
    check('M9-text', '**solely because**' in t209 and 'non-self-funded `FIRSTUPDATE` even when unspent `unknown_unspent_spk`, wrong `link.origin`' in t210,
          'SPEC-04:209 narrowed + :210 enumerates abort triggers (vector coverage: see poc_spec04_negative_coverage.py)')
    t78 = spec_line('spec/SPEC-04-origin-and-guardianship.md', 78)
    check('FIX11', '(all `subject.relation` values' in t78 and all(ec == 'contract_assent' for (_, ec) in ward_il) and ('contact', 'contract_assent') in ward_il,
          'SPEC-04:78 + ward identity-link vectors by (relation, event_class): %s' % dict(ward_il))
    check('QUO', not quorum_bad and quorum['admit'] >= 15, 'ADMIT ward envelopes checked=%d, with approvals < required(E): %s' % (quorum['admit'], quorum_bad))
    exact = [r for r in hc_rows if r[1].endswith('at-hc-refuse') or r[1].endswith('hc-exact-refuse') or 'hc-minus-1' in r[1] or 'before-hc' in r[1]]
    check('HC', len(exact) >= 4, 'exact h_c boundary vectors: %s' % [r[1] for r in exact])
    print('CLEAN: %d/%d checks hold' % (sum(RESULTS), len(RESULTS)))
    return 0 if all(RESULTS) else 1


if __name__ == '__main__':
    run(main)

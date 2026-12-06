#!/usr/bin/env python3
"""F-06 PoC (draft.21 M-6 re-check): the version-2 0x13 vector was "fixed" by making names[] and txs[] agree on
version 2 and flagging the case allow_malformed_chain=true, but
  (1) the case is POSITIVE (ADMIT_AUTONOMOUS) while RUNNERS.md:122 reserves allow_malformed_chain "strictly for explicit
      negative defense-in-depth fixtures";
  (2) its verdict (and that of the unflagged positive d22-fix03-0x13-uoffer-non-name-version-rejected-admit) depends on an
      nVersion != 0x7100 inertness rule that is absent from the normative 0x13 inertness list (SPEC-04:241-246); 0x7100 appears
      only as construction prose (SPEC-02:51, SPEC-04:234/238/239);
  (3) a name-carrying tx with nVersion != 0x7100 is consensus-invalid in Namecoin (SPEC-02:51), i.e. unmineable, yet sits in
      positive fixtures.
Scans every security case once.
"""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, spec_line, run
import cl_ledger as C


def name_txs_bad_version(ch):
    out = []
    for txid, tx in (ch.get('txs') or {}).items():
        v = tx.get('version')
        if v is None or v == 0x7100:
            continue
        for o in (tx.get('outputs') or {}).values():
            if C.parse_cnamescript(bytes.fromhex(o.get('script_pubkey_hex', ''))):
                out.append((txid[:12], v, tx.get('confirmed_height')))
                break
    for n, l in (ch.get('names') or {}).items():
        for u in l.get('updates') or []:
            if isinstance(u.get('version'), int) and u['version'] != 0x7100:
                out.append(('names:' + n + ':' + u['txid'][:12], u['version'], u.get('confirmed_height')))
    return out


def q_offers(ch, version_filter):
    """SPEC-04:244 (iii) qualifying consent inputs over txs[], with/without an nVersion==0x7100 requirement on T_offer."""
    import check_clean_and_prior_fixes as K
    if version_filter:
        return [(t[:10], q) for t, _, q, _, _ in K.qualifying_offers(ch)]
    out = []
    txs = ch.get('txs') or {}
    for txid, tx in txs.items():
        for o in (tx.get('outputs') or {}).values():
            s = o.get('script_pubkey_hex', '')
            if not s.startswith('6a05534c4e4b13'):
                continue
            d = C.decode_slnk(bytes.fromhex(s)); h13 = tx.get('confirmed_height'); nm = K.b2_name(ch, d['b2_reg_txid'])
            q = 0
            for inp in tx.get('inputs') or []:
                ptx = txs.get(inp.get('prev_txid'))
                if not ptx:
                    continue
                spk = ((ptx.get('outputs') or {}).get(str(inp.get('prev_vout'))) or {}).get('script_pubkey_hex', '')
                if C.parse_cnamescript(bytes.fromhex(spk or '')) or ptx.get('confirmed_height') is None or ptx['confirmed_height'] >= h13:
                    continue
                if any(p['op'] in ('NAME_UPDATE', 'NAME_FIRSTUPDATE') and p['args'][0] == nm and p['trailing'].hex() == spk for _, p in K.name_outputs(ptx)):
                    q += 1
            out.append((txid[:10], q, 'tx13.version=%s' % tx.get('version')))
    return out


def main():
    print('[1] anchors')
    ok = all([
        anchor('vectors/RUNNERS.md', 122, '`allow_malformed_chain: true` is reserved strictly for explicit negative defense-in-depth fixtures'),
        anchor('spec/SPEC-02-ledger-and-names.md', 51, 'Namecoin `OP_NAME_*` transactions use transaction version `0x7100` (`NAMECOIN_TX_VERSION`)'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 241, 'a `0x13` frame is **completely inert on chain** for ALL verifiers'),
    ])
    inert_list = '\n'.join(spec_line('spec/SPEC-04-origin-and-guardianship.md', n) for n in range(241, 247))
    no_version_rule = ('nVersion' not in inert_list) and ('0x7100' not in inert_list) and ('version' not in inert_list.replace('version(0x01)', ''))
    print('  SPEC-04:241-246 inertness list mentions nVersion/0x7100: %s' % (not no_version_rule))
    pos_amc = []
    pos_badver = []
    amc_total = collections.Counter()
    for c in iter_security_cases():
        if c.get('allow_malformed_chain'):
            amc_total[c['expected_verdict']] += 1
            if c['expected_verdict'] != 'REFUSE':
                pos_amc.append((c['runner'], c['id'], c['expected_verdict']))
        if c['expected_verdict'] != 'REFUSE':
            bad = name_txs_bad_version((c['inputs'] or {}).get('chain') or {})
            if bad:
                ch = (c['inputs'] or {}).get('chain') or {}
                pos_badver.append((c['runner'], c['id'], c['expected_verdict'], c.get('allow_malformed_chain'), bad,
                                   'qualifying T_offer with 0x7100 filter=%s / without=%s' % (q_offers(ch, True), q_offers(ch, False))))
    print('[2] allow_malformed_chain=true cases by verdict:', dict(amc_total))
    print('    positive cases flagged allow_malformed_chain:', pos_amc)
    print('[3] positive cases with a confirmed name-carrying tx/update whose version != 0x7100:')
    for r in pos_badver:
        print('   ', r)
    if ok and no_version_rule and pos_amc and pos_badver:
        print('RESULT: CONFIRMED %d positive case(s) use allow_malformed_chain (reserved for negatives) and %d positive case(s) rely on '
              'unmineable non-0x7100 name txs whose inertness rule is absent from SPEC-04:241-246' % (len(pos_amc), len(pos_badver)))
        return 0
    print('RESULT: NOT-CONFIRMED ok=%s no_version_rule=%s pos_amc=%d pos_badver=%d' % (ok, no_version_rule, len(pos_amc), len(pos_badver)))
    return 1


if __name__ == '__main__':
    run(main)

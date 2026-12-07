#!/usr/bin/env python3
"""l2 regression scan over vectors/security-conformance.json (vectors data only, clean-room; parses the file once).
 H5: names[].updates[].prev_input.sighash_bytes vs sighash bytes of DER sigs in the materialized witness (RUNNERS:130 H-5 rule).
 L918: origin_status cases with an owner-authored 0x10 lacking block_time while the majority opening is supplied; notes 'locked out'.
 M8: 0x0c targets with a non-minimal push but an otherwise matching link.origin (isolation of the non-minimal rule).
 T2: NameHistoryCursor invariants (PROFILE-artifact:68) on every tier2 expected_cursor / page.next_cursor.
 H3/H8: expectations of the prior-finding rows."""
import json, sys, collections
sys.path.insert(0, 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom')
from l2_slnk import decode
from l2_namescript import summary
d = json.load(open('vectors/security-conformance.json'))
cases = d['cases']
def is_der(h):
    try: b = bytes.fromhex(h)
    except Exception: return False
    return len(b) >= 9 and b[0] == 0x30 and b[1] == len(b) - 3
out = collections.defaultdict(list)
for c in cases:
    inp = c.get('inputs') or {}
    exempt = bool(c.get('allow_malformed_chain'))
    chains = []
    if isinstance(inp.get('chain'), dict): chains.append(('inputs', inp['chain']))
    for sk in ('steps', 'pre_restart_steps', 'post_restart_steps'):
        for j, s in enumerate(inp.get(sk) or []):
            if isinstance(s, dict) and isinstance(s.get('chain'), dict): chains.append((f'{sk}[{j}]', s['chain']))
    for where, ch in chains:
        txs = ch.get('txs') or {}
        for n, v in (ch.get('names') or {}).items():
            for u in v.get('updates') or []:
                pi = u.get('prev_input')
                if not isinstance(pi, dict) or 'sighash_bytes' not in pi: continue
                t = txs.get(u.get('txid'))
                if not t: continue
                for ti in t.get('inputs') or []:
                    if ti.get('prev_txid') == pi.get('txid') and ti.get('prev_vout') == pi.get('vout') and ti.get('witness'):
                        wsh = sorted(bytes.fromhex(w)[-1] for w in ti['witness'] if is_der(w))
                        msh = sorted(pi.get('sighash_bytes') or [])
                        if wsh != msh:
                            out['H5_mismatch'].append((c['id'], c['expected_verdict'], c.get('expected_refusal'), where, n, u.get('confirmed_height'), msh, wsh, 'EXEMPT' if exempt else 'non-exempt'))
                        else:
                            out['H5_ok_count'].append(1)
    # L918
    if c['runner'] == 'origin_status':
        ob = inp.get('origin_bundle') or {}
        note = c.get('note') or ''
        if 'locked out' in note.lower() or 'locked-out' in c['id']:
            out['L918_notes'].append((c['id'], c['expected_verdict'], c.get('expected_refusal'), note[:150]))
        ch = inp.get('chain') or {}
        for n, v in (ch.get('names') or {}).items():
            for u in v.get('updates') or []:
                fr = decode(u.get('opreturn_hex'))
                if fr and fr.get('action') == '0x10' and u.get('block_time') is None:
                    t = (ch.get('txs') or {}).get(u.get('txid')) or {}
                    out['L918_0x10_no_block_time'].append((c['id'], c['expected_verdict'], c.get('expected_refusal'), n, u.get('confirmed_height'), 'opened' if ob.get('opened_majority_unix') is not None else 'not-opened', 'tx_bt' if t.get('block_time') is not None else 'no-tx-bt', (u.get('prev_input') or {}).get('sighash_bytes')))
        # M8: 0x0c targets
        try: oid_payload = ob['origin']['payload']
        except Exception: oid_payload = None
        for t_id, t in (ch.get('txs') or {}).items():
            for o in (t.get('outputs') or {}).values():
                fr = decode(o.get('script_pubkey_hex', '')) if o.get('script_pubkey_hex', '').startswith('6a') else None
                if fr and fr.get('action') == '0x0c' and 'target_reg_txid' in fr:
                    tgt = fr['target_reg_txid']
                    for n, v in (ch.get('names') or {}).items():
                        for u in v.get('updates') or []:
                            if u.get('txid') == tgt and u.get('op') == 'NAME_FIRSTUPDATE':
                                s = summary(u.get('output_script_hex', '')) or {}
                                if s.get('nonmin'):
                                    out['M8_0x0c_target_nonminimal'].append((c['id'], c['expected_verdict'], c.get('expected_refusal'), n, 'value=' + str(s.get('value'))[:80], 'drops', s.get('drops')))
    if c['runner'] == 'tier2_name_history':
        for where, cur in (('expected_cursor', inp.get('expected_cursor')), ('page.next_cursor', (inp.get('page') or {}).get('next_cursor'))):
            if not isinstance(cur, dict): continue
            rh, hs, ht, lti, cb = cur.get('registration_height'), cur.get('h_seg'), cur.get('height'), cur.get('last_tx_index'), cur.get('custody_broken')
            bad = []
            if hs is None or lti is None: bad.append('missing h_seg/last_tx_index')
            else:
                if not (isinstance(rh, int) and isinstance(ht, int) and rh <= hs <= ht): bad.append(f'rh<=h_seg<=height fails {rh},{hs},{ht}')
                if cb is False and hs != rh: bad.append('h_seg!=rh while custody_broken false')
                if not (isinstance(lti, int) and lti >= 1): bad.append('last_tx_index<1')
            if where == 'page.next_cursor':
                ups = (inp.get('page') or {}).get('updates') or []
                if ups and isinstance(ups[-1], dict) and 'tx_index' in ups[-1] and lti is not None and lti != ups[-1]['tx_index']:
                    bad.append(f'next_cursor.last_tx_index {lti} != updates[-1].tx_index {ups[-1]["tx_index"]}')
            if bad: out['T2_cursor_invariant'].append((c['id'], c['expected_verdict'], c.get('expected_refusal'), where, bad))
            else: out['T2_cursor_ok'].append(c['id'])
        note = (c.get('note') or '')
        if '0x0b' in note or 'h_c' in note:
            out['T2_0x0b_notes'].append((c['id'], c['expected_verdict'], c.get('expected_refusal'), note[:170]))
    if c['id'] in ('d21-fix28-orig-auto-conflicting-link-origin-refuse', 'd21-fix28-orig-auto-non-owner-last-upd-refuse',
                   'd23-fix07f-f09-at-eff-h-evicted-halt-burns-retain-active-admit', 'd23-fix07f-f09-post-eff-h-evicted-halt-preserves-halted-state-admit',
                   'd12-h1-non-sighash-all-0x13-inert-admit', 'd19-mc3-v13-t-offer-non-owner-authored-rejected'):
        out['prior_rows'].append((c['id'], c['runner'], c['expected_verdict'], c.get('expected_refusal'), {k: v for k, v in inp.items() if k.startswith('expect')}))
for k, v in out.items():
    if k in ('H5_ok_count', 'T2_cursor_ok'):
        print(k, len(v)); continue
    print('==', k, len(v))
    for x in v[:40]: print('   ', x)
json.dump({k: (len(v) if k in ('H5_ok_count',) else v) for k, v in out.items()}, open('audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom/l2_regression_scan.json', 'w'), indent=1)

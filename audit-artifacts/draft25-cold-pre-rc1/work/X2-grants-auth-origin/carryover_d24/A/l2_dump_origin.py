#!/usr/bin/env python3
"""l2 helper: compact dump of an origin_status case (names/updates with decoded SLNK frames, origin params)."""
import json, sys
W = 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom'
d = json.load(open(W + '/cases_d24.json'))
allc = {**d['new'], **d['changed']}
def slnk(h):
    if not h: return None
    b = bytes.fromhex(h)
    # 6a <push> 'SLNK' action ...
    try:
        i = 1
        op = b[i]; i += 1
        if op == 0x4c: ln = b[i]; i += 1
        elif op <= 0x4b: ln = op
        else: return 'nonstd'
        data = b[i:i+ln]
        if data[:4] != b'SLNK': return 'notSLNK'
        act = data[4]
        rest = data[5:]
        return f'0x{act:02x}:{rest.hex()[:80]}'
    except Exception as e:
        return 'err'
def dec_value(spk):
    # name script: 52/53 <name> [<rand> for 52?]...
    return None
def main(cid):
    c = allc[cid]; i = c['inputs']
    print('==', cid, c['expected_verdict'], c['expected_refusal'])
    print('note:', c['note'])
    print('inputs keys', sorted(i))
    for k in i:
        if k.startswith('expect') or k in ('at_height', 'at_time', 'max_automaton_steps', 'operator_min_depth', 'historical_existence_only'):
            print('  ', k, '=', json.dumps(i[k])[:300])
    ob = i['origin_bundle']; o = ob['origin']['payload']
    print('bundle keys', sorted(ob))
    print('origin_class', o.get('origin_class'), 'name_recovery', json.dumps(o.get('name_recovery'))[:400])
    print('claims', json.dumps(o.get('claims'))[:300])
    ch = i['chain']
    print('tip', ch['tip_height'], 'now', ch['now'], 'txindex', ch.get('txindex'), 'absent', ch.get('absent_txids'))
    names = ch.get('names', {})
    for n, v in names.items():
        ups = v.get('updates', [])
        print(' NAME', n, 'reg', v.get('registration', {}).get('txid', '')[:12], 'n_upd', len(ups), {k: v2 for k, v2 in v.items() if k not in ('updates', 'registration')})
        for u in ups[:200]:
            fr = slnk(u.get('opreturn_hex'))
            pi = u.get('prev_input') or {}
            print('    ', u.get('confirmed_height'), u['op'][5:], u['txid'][:10], 'sh', pi.get('sighash_bytes'), 'bt', u.get('block_time'), 'fr', fr, 'val', (u.get('value') or '')[:120] if isinstance(u.get('value'), str) else '')
    regs = ch.get('name_registrations', {})
    for n, lst in regs.items():
        print(' REGS', n, len(lst))
if __name__ == '__main__':
    for cid in sys.argv[1:]: main(cid)

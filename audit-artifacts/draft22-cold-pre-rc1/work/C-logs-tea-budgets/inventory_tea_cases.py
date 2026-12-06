#!/usr/bin/env python3
"""Slice C: inventory of every vector case configuring a TrustedEpochAnchor (any site), parsed once.
For each: runner, verdict/code, TEA shape (terminal, seq, has ancestor_log_ids, len), where the TEA sits relative to
the presented predecessor_chain (index of TEA log in chain; #entries below TEA), expected_log_id role.
"""
import json, sys

def find_teas(o, path=''):
    out = []
    if isinstance(o, dict):
        for k, v in o.items():
            if k == 'trusted_epoch_anchor' and isinstance(v, dict):
                out.append((path + '.' + k, v))
            elif k != 'chain':
                out += find_teas(v, path + '.' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            out += find_teas(v, path + '[%d]' % i)
    return out

def find_chains(o, path=''):
    out = []
    if isinstance(o, dict):
        for k, v in o.items():
            if k in ('predecessor_chain', 'release_predecessor_chain') and isinstance(v, list):
                out.append((path + '.' + k, v))
            elif k != 'chain':
                out += find_chains(v, path + '.' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            out += find_chains(v, path + '[%d]' % i)
    return out

def main():
    sec = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    rows = []
    for c in sec['cases']:
        teas = find_teas(c.get('inputs', {}))
        if not teas:
            continue
        chains = find_chains(c.get('inputs', {}))
        for tp, t in teas:
            anc = t.get('ancestor_log_ids')
            info = {'id': c['id'], 'runner': c['runner'], 'v': c['expected_verdict'], 'code': c.get('expected_refusal'),
                    'tea_path': tp, 'tea_term': t.get('terminal'), 'tea_seq': t.get('seq'),
                    'tea_lid': t['log_id'][:8], 'root': t['root_log_id'][:8], 'pred': (t.get('predecessor_log_id') or '')[:8],
                    'anc_len': None if anc is None else len(anc)}
            pcs = []
            for cp_path, ch in chains:
                lids = [h['checkpoint']['payload']['log_id'][:8] for h in ch]
                idx = lids.index(info['tea_lid']) if info['tea_lid'] in lids else None
                pcs.append((cp_path, len(ch), idx, None if idx is None else len(ch) - idx - 1))
            info['pchains'] = pcs
            el = None
            inp = c.get('inputs', {})
            if 'expected_log_id' in inp:
                e = inp['expected_log_id'][:8]
                el = 'tea' if e == info['tea_lid'] else 'root' if e == info['root'] else 'pred' if e == info['pred'] else \
                     ('anc[%d]' % [a[:8] for a in anc].index(e) if anc and e in [a[:8] for a in anc] else 'other:' + e)
            info['expected_log_id'] = el
            rows.append(info)
    for r in rows:
        print('%-66s %-14s %-6s %-20s term=%-5s seq=%-4s anc=%-4s exp=%-8s chains=%s' % (
            r['id'][:66], r['runner'], r['v'], r['code'] or '', r['tea_term'], r['tea_seq'], r['anc_len'],
            r['expected_log_id'], [(n, i, b) for _, n, i, b in r['pchains']]))
    print('TOTAL TEA-configured cases:', len(set(r['id'] for r in rows)))
    print('with ancestor_log_ids:', len(set(r['id'] for r in rows if r['anc_len'])))
    print('compact TEA + entries presented below TEA:', sorted(set(r['id'] for r in rows if not r['anc_len'] and any(b for _, _, _, b in r['pchains']))))
    print('full TEA (ancestor_log_ids) + entries presented below TEA:', sorted(set(r['id'] for r in rows if r['anc_len'] and any(b for _, _, _, b in r['pchains']))))
    json.dump(rows, open('/tmp/claude-1001/s/461165892664/scratchpad/c-slice/tea_rows.json', 'w'), indent=1)

if __name__ == '__main__':
    main()

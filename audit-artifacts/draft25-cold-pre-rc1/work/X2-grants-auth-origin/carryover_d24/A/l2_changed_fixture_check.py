#!/usr/bin/env python3
"""l2: sample structural check of changed OLD fixtures in the l2 domain (origin_status, name_resolve, tier2 header rewrites).
Checks (d24 versions): prevout_script_pubkey_hex == referenced output script; spent_by_txid back-links; name-script txs carry
version 28928 when version present; for tier2 header-rewritten bridge pages: len(headers) >= 2 and next_header_checkpoint height == headers[-1].height."""
import json, sys
W = 'audit-artifacts/draft24-cold-pre-rc1/work/A-security-rows-cleanroom'
p = json.load(open(W + '/fixture_change_paths.json'))
f = json.load(open(W + '/fixture_changed_cases.json'))
bad_total = 0
for cid, v in p.items():
    if v['runner'] not in ('origin_status', 'name_resolve', 'tier2_name_history'): continue
    c = f['d24'][cid]; inp = c['inputs']
    if v['runner'] == 'tier2_name_history':
        if not any(k.startswith('/page/headers') for k in v['patterns']): continue
        pg = inp['page']; hs = pg.get('headers', []); nh = pg.get('next_header_checkpoint')
        ok = len(hs) >= 2 and (nh is None or nh.get('height') == hs[-1].get('height'))
        print('T2', cid, c['expected_verdict'], c['expected_refusal'], 'headers', [h.get('height') for h in hs], 'nhc', nh and nh.get('height'), 'updates', len(pg.get('updates', [])), 'has_more', pg.get('has_more'), 'OK' if ok else 'CHECK')
        continue
    ch = inp.get('chain') or {}; txs = ch.get('txs') or {}
    bad = []
    for t, tv in txs.items():
        outs = tv.get('outputs') or {}
        is_name = any((o.get('script_pubkey_hex') or '')[:2] in ('51', '52', '53') for o in outs.values())
        if is_name and 'version' in tv and tv['version'] != 28928: bad.append(f'{t[:10]} name-tx version {tv["version"]}')
        for i in tv.get('inputs') or []:
            pt = txs.get(i.get('prev_txid'))
            if pt is None: continue
            po = (pt.get('outputs') or {}).get(str(i.get('prev_vout')))
            if po is None: bad.append(f'{t[:10]} spends missing output {i.get("prev_txid","")[:10]}:{i.get("prev_vout")}'); continue
            if i.get('prevout_script_pubkey_hex') is not None and po.get('script_pubkey_hex') != i['prevout_script_pubkey_hex']:
                bad.append(f'{t[:10]} prevout spk mismatch')
            if po.get('spent_by_txid') not in (None, t): bad.append(f'{t[:10]} spends output whose spent_by_txid={po.get("spent_by_txid","")[:10]}')
    print(v['runner'], cid, c['expected_verdict'], c['expected_refusal'], 'n_txs', len(txs), 'issues', len(bad), bad[:4])
    bad_total += len(bad)
print('RESULT-INFO: structural issues in changed origin/name fixtures:', bad_total)

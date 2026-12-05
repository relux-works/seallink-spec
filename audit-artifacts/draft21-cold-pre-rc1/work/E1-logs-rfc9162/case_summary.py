#!/usr/bin/env python3
"""Compact human-readable summary of security-conformance cases (0x14 runners) for spec-text
re-derivation. Usage (repo root): case_summary.py <case-id> [<case-id> ...]
Decodes SLNK frames, maps 0x14 commitments to the checkpoint objects present in the case,
recomputes checkpoint_state_id / log_id with clean-room primitives."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import checkpoint_state_id, content_addr, compute_log_id, object_id

SUB = '/tmp/claude-1001/s/447856876254/scratchpad/e1_sec_subset.json'

def load():
    if os.path.exists(SUB):
        return {c['id']: c for c in json.load(open(SUB))}
    d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    return {c['id']: c for c in d['cases']}

def frames(tx):
    out = []
    srcs = []
    for o in tx.get('opreturns') or []:
        srcs.append(o.get('script_pubkey_hex') or o.get('hex') or '')
    for k, o in (tx.get('outputs') or {}).items():
        if o.get('script_pubkey_hex', '').startswith('6a'):
            srcs.append(o['script_pubkey_hex'])
    if not srcs and tx.get('opreturn_hex'):
        srcs.append(tx['opreturn_hex'])
    for h in srcs:
        if h.startswith('6a05534c4e4b'):
            act = h[12:14]; body = h[16:]
            out.append((act, body[2:66]))
    return out

def collect_objs(o, acc, path=''):
    if isinstance(o, dict):
        if 'payload' in o and isinstance(o['payload'], dict) and o['payload'].get('type', '').startswith('seallink-'):
            acc.append((path, o))
        for k, v in o.items():
            collect_objs(v, acc, path + '/' + k)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            collect_objs(v, acc, path + '/%d' % i)

def summarize(c):
    inp = c['inputs']
    print('=' * 100)
    print('ID', c['id'], '| runner', c['runner'], '| module', c.get('module'), '| expect', c['expected_verdict'], c['expected_refusal'])
    print('NOTE', c.get('note', ''))
    objs = []
    collect_objs({k: v for k, v in inp.items() if k != 'chain'}, objs)
    ca_map = {}
    for p, o in objs:
        pl = o['payload']
        ca = content_addr(o).hex()
        ca_map[ca] = p
        extra = ''
        if pl['type'] == 'seallink-log-checkpoint/1':
            extra = 'seq=%s term=%s log=%s csid=%s prev_cid=%s root=%s cec=%s bc=%s pred=%s ptdr=%s next=%s hnext=%s gso=%s:%s' % (
                pl.get('seq'), pl.get('terminal'), pl.get('log_id', '')[:8], checkpoint_state_id(pl).hex()[:8],
                pl.get('prev_checkpoint_id', '')[:8], pl.get('checkpoints_root', '')[:8], pl.get('cumulative_entries_count'),
                pl.get('batch_count'), pl.get('predecessor_log_id', '')[:8], pl.get('predecessor_terminal_denials_root', '')[:8],
                'Y' if 'next_log_policy' in pl else '-', 'Y' if 'handover_next_policy' in pl else '-',
                pl.get('genesis_seal_outpoint', {}).get('txid', '')[:8], pl.get('genesis_seal_outpoint', {}).get('vout'))
            try:
                lid = compute_log_id(pl['network'], pl['genesis'], pl['role'], pl['issuer']['name'], pl['issuer']['registration'],
                                     pl['genesis_seal_outpoint'], pl.get('predecessor_log_id'), pl.get('predecessor_terminal_denials_root'))
                extra += ' log_id_ok=%s' % (lid.hex() == pl.get('log_id'))
            except Exception as e:
                extra += ' log_id_err=%s' % e
            extra += ' prev_out=%s:%s' % (pl.get('prev_log_outpoint', {}).get('txid', '')[:8], pl.get('prev_log_outpoint', {}).get('vout'))
        elif pl['type'] in ('seallink-log-revocation/1', 'seallink-log-reinstatement/1'):
            extra = 'dkey=%s state_seq=%s log=%s prev_rec=%s' % (pl.get('denial_key', '')[:20], pl.get('state_seq'), pl.get('log_id', '')[:8], pl.get('prev_record_id', '')[:8])
        print('  OBJ %-55s %-30s ca=%s %s' % (p[:55], pl['type'], ca[:8], extra))
    print('  INPUT KEYS', sorted(k for k in inp if k != 'chain'))
    for k in sorted(inp):
        if k in ('chain',):
            continue
        v = inp[k]
        if isinstance(v, (str, int, bool)) or v is None:
            print('   ', k, '=', v)
    if 'trusted_epoch_anchor' in inp:
        print('  TEA', json.dumps(inp['trusted_epoch_anchor'])[:600])
    j = inp.get('journal') or {}
    for lid, h in (j.get('log_heads') or {}).items():
        hh = {k: (v[:8] if isinstance(v, str) else v) for k, v in h.items() if k not in ('checkpoints_peaks', 'next_log_policy', 'handover_next_policy', 'issuer_registration')}
        print('  HEAD', lid[:8], hh, 'peaks_len', len(h.get('checkpoints_peaks', [])))
    for ck, cv in (j.get('closures') or {}).items():
        print('  CLOSURE', ck[:90], json.dumps(cv)[:200])
    ch = inp.get('chain')
    if isinstance(ch, dict):
        blocks = ch.get('blocks', {})
        print('  CHAIN tip', ch.get('tip_height'), 'now', ch.get('now'), 'blocks', len(blocks))
        for txid, tx in ch.get('txs', {}).items():
            bh = tx.get('block_hash')
            active = bh in blocks and blocks.get(bh) == tx.get('confirmed_height')
            fr = frames(tx)
            frs = ' '.join('%s:%s%s' % (a, cm[:8], ('->' + ca_map[cm][:40]) if cm in ca_map else '') for a, cm in fr)
            ins = ' '.join('%s:%s' % (i.get('prev_txid', '')[:8], i.get('prev_vout')) for i in tx.get('inputs', []))
            outs = ' '.join('%s[%s%s]' % (k, o.get('script_pubkey_hex', '')[:10], (' spent_by=' + o['spent_by_txid'][:8]) if o.get('spent_by_txid') else ('' if not o.get('absent_from_utxo') else ' ABSENT')) for k, o in sorted((tx.get('outputs') or {}).items()))
            print('   TX %s h=%s active=%s mp=%s in=[%s] out=[%s] frames=[%s]' % (txid[:8], tx.get('confirmed_height'), active, tx.get('in_mempool'), ins, outs, frs))
        for nm, nv in (ch.get('names') or {}).items():
            ups = nv.get('updates') or []
            print('   NAME', nm, 'regs', len(nv.get('registrations') or []), 'updates', len(ups), 'expired', nv.get('expired'))
            for u in ups:
                fr = []
                for o in (u.get('opreturns') or []):
                    h = o.get('script_pubkey_hex', '') if isinstance(o, dict) else ''
                    if h.startswith('6a05534c4e4b'):
                        fr.append(h[12:14] + ':' + h[18:82][:8] + (('/hc=' + str(int.from_bytes(bytes.fromhex(h[82:98]), 'little'))) if h[12:14] == '0b' else ''))
                if u.get('opreturn_hex', '').startswith('6a05534c4e4b'):
                    h = u['opreturn_hex']; fr.append(h[12:14] + ':' + h[18:82][:8] + (('/hc=' + str(int.from_bytes(bytes.fromhex(h[82:98]), 'little'))) if h[12:14] == '0b' else ''))
                print('     UPD h=%s txid=%s frames=%s' % (u.get('confirmed_height'), u.get('txid', '')[:8], fr))

if __name__ == '__main__':
    m = load()
    for cid in sys.argv[1:]:
        if cid in m:
            summarize(m[cid])
        else:
            print('NO SUCH CASE', cid)

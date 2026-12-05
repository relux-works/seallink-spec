#!/usr/bin/env python3
"""PoC E1-F2: after a reorg in which the operator lawfully re-broadcasts the persisted head checkpoint
in a NEW transaction (SPEC-05:167 operator rule 2: same checkpoint_state_id, 'varying only
prev_log_outpoint / fee inputs'), the stated stateful UTXO walk (SPEC-05:177: walk 'until reaching the
persisted log-head [enforcing ... exact prev_head.next_log_outpoint, prev_head.checkpoint_id ...]')
can never terminate, so a literal implementation refuses CHAIN_FRAME_INVALID forever. The canonical
vector d17-mut-log-reorg-same-state-id-admit nevertheless expects ADMIT, i.e. an unstated rule
(terminate at (reorg_prev_checkpoint_txid, 1) when csid matches) is required.
Run from repo root."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import checkpoint_state_id, content_addr, object_id

def main():
    d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    c = next(x for x in d['cases'] if x['id'] == 'd17-mut-log-reorg-same-state-id-admit')
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    inp = c['inputs']; ch = inp['chain']; cp = inp['checkpoint']['payload']; rp = inp['reorg_prev_checkpoint']
    ph = list(inp['journal']['log_heads'].values())[0]
    walk_rule = [i + 1 for i, l in enumerate(spec) if 'exact `prev_head.next_log_outpoint`' in l]
    rebroadcast_rule = [i + 1 for i, l in enumerate(spec) if 're-broadcast a transaction carrying the exact original `checkpoint_state_id`' in l]
    print('SPEC-05 walk-termination rule lines:', walk_rule, '| operator re-broadcast rule lines:', rebroadcast_rule)
    print('expected:', c['expected_verdict'], c['expected_refusal'])
    head_tx_present = ph['checkpoint_txid'] in ch['txs']
    head_block_active = ch['blocks'].get(ph['block_hash']) == ph.get('confirmed_height')
    target = ph.get('next_log_outpoint') or {'txid': ph['checkpoint_txid'], 'vout': 1}
    hops = cp['seq'] - ph['max_seq']
    cur = cp['prev_log_outpoint']; reached = [cur]
    for _ in range(hops - 1):
        cur = ch['txs'][cur['txid']]['inputs'][0]; cur = {'txid': cur['prev_txid'], 'vout': cur['prev_vout']}; reached.append(cur)
    reaches_head = reached[-1] == target
    csid_eq = checkpoint_state_id(rp['payload']).hex() == ph['checkpoint_state_id']
    same_obj = object_id(rp['payload']).hex() == ph['checkpoint_object_id']
    print('persisted head: max_seq=%d txid=%s.. present in chain=%s, block active=%s' % (ph['max_seq'], ph['checkpoint_txid'][:12], head_tx_present, head_block_active))
    print('persisted head fields present (SPEC-05:189 mandatory): checkpoint_id=%s checkpoints_peaks=%s cumulative_entries_count=%s next_log_outpoint=%s' % (
        'checkpoint_id' in ph, 'checkpoints_peaks' in ph, 'cumulative_entries_count' in ph, 'next_log_outpoint' in ph))
    print('cp.seq=%d -> hops=%d; walk reaches %s:%d ; target prev_head.next_log_outpoint=%s:%d -> reached=%s' % (
        cp['seq'], hops, reached[-1]['txid'][:12], reached[-1]['vout'], target['txid'][:12], target['vout'], reaches_head))
    print('re-broadcast reorg_prev: txid=%s.. csid==prev_head.csid=%s, same payload object_id=%s' % (inp['reorg_prev_checkpoint_txid'][:12], csid_eq, same_obj))
    if walk_rule and rebroadcast_rule and not head_tx_present and not reaches_head and csid_eq and c['expected_verdict'] == 'ADMIT':
        print('RESULT: CONFIRMED')
        print('reason: literal SPEC-05:177 walk cannot reach the orphaned prev_head.next_log_outpoint (-> CHAIN_FRAME_INVALID) but the canonical vector expects ADMIT; termination at reorg_prev_checkpoint_txid is unstated')
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED')
    print('reason: walk reaches the persisted head or vector does not expect ADMIT')
    sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: ERROR', repr(e)); sys.exit(2)

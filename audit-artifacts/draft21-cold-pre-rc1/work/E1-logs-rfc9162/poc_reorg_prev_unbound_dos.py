#!/usr/bin/env python3
"""PoC E1-F1: reorg_prev_checkpoint is not bound to (log_id, seq == prev_head.max_seq, leaf_index) in
SPEC-05 §6; the literal rule 'any operator-signed checkpoint_state_id mismatch on reorg_prev_checkpoint
... MUST immediately persist durable LOG_COMPROMISED' (SPEC-05:196, :197) therefore
 (a) lets ANY third party permanently close an HONEST log at a stateful verifier using only public,
     authentic data (an earlier honest checkpoint + its RFC 9162 inclusion proof), and
 (b) contradicts the canonical vector d19-mc5-cp-reorg-prev-wrong-lid-refuse (expects non-closing
     CHAIN_FRAME_INVALID), while d17-mut-log-reorg-wrong-seq-prev-refuse is engineered with an equal
     checkpoint_state_id and so cannot detect a closure-first implementation.
Clean-room: SPEC-05 text + clean-room primitives + pure-Python BIP-340. Run from repo root.
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import ckpt_leaf, checkpoint_state_id, content_addr, verify_inclusion
from sigcheck import envelope_sig_ok

def B(h): return bytes.fromhex(h)

def frame_commit(tx):
    o = (tx.get('outputs') or {}).get('0', {}).get('script_pubkey_hex', '')
    return o[18:82] if o.startswith('6a05534c4e4b14') else None

def literal_reorg_prev_step(prev_head, cp_env, rp_env, rp_txid, rp_proof, chain):
    """SPEC-05:196 (non-reorg 'OR reorg_prev_*' branch) / :197 (reorg branch), read literally:
    verify the presented reorg_prev is operator-signed + anchored + RFC 9162-included in cp.checkpoints_root;
    then 'any operator-signed checkpoint_state_id mismatch on reorg_prev_checkpoint' -> durable LOG_COMPROMISED."""
    cp, rp = cp_env['payload'], rp_env['payload']
    tx = chain['txs'].get(rp_txid)
    if not tx or chain['blocks'].get(tx.get('block_hash')) != tx.get('confirmed_height') or frame_commit(tx) != content_addr(rp_env).hex():
        return 'CHAIN_FRAME_INVALID (reorg_prev not anchored)'
    leaf = ckpt_leaf(rp['seq'] - 1, checkpoint_state_id(rp))       # C(reorg_prev)
    if not verify_inclusion(rp_proof['leaf_index'], rp_proof['tree_size'], leaf, [B(h) for h in rp_proof['hashes']], B(cp['checkpoints_root'])):
        return 'CHAIN_FRAME_INVALID (inclusion)'
    signed = envelope_sig_ok(rp_env, cp['issuer']['role_policy']) and rp['issuer'] == cp['issuer']
    if signed and checkpoint_state_id(rp).hex() != prev_head['checkpoint_state_id']:
        return 'LOG_COMPROMISED (durable closure)'
    return 'OK'

def main():
    d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    cases = {c['id']: c for c in d['cases']}
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()

    # ---- (0) text: no binding of reorg_prev seq / log_id / leaf_index anywhere in SPEC-05
    bind_pat = re.compile(r'reorg_prev_checkpoint[^`]*\.(payload\.)?(seq|log_id)\b|reorg_prev_checkpoints_proof\.(leaf_index|tree_size)')
    binds = [i + 1 for i, l in enumerate(spec) if bind_pat.search(l)]
    closure_lines = [i + 1 for i, l in enumerate(spec) if 'mismatch on `reorg_prev_checkpoint`' in l or
                     ('reorg_prev_checkpoint` has `checkpoint_state_id != prev_head.checkpoint_state_id' in l)]
    print('SPEC-05 lines binding reorg_prev seq/log_id/leaf_index:', binds or 'none')
    print('SPEC-05 lines mandating LOG_COMPROMISED on reorg_prev csid mismatch:', closure_lines)

    # ---- (a) honest-log DoS built from the ADMIT vector d21-fix02-log-jump-with-consistency-proof-admit
    base = cases['d21-fix02-log-jump-with-consistency-proof-admit']
    inp = base['inputs']; chain = inp['chain']; cp_env = inp['checkpoint']; cp = cp_env['payload']
    ph = list(inp['journal']['log_heads'].values())[0]
    cp1 = None
    for c in d['cases']:                     # honest cp_1 of the same log, published in another vector
        for k in ('checkpoint', 'cp_prev', 'cp_a', 'prev_checkpoint', 'reorg_prev_checkpoint'):
            e = c['inputs'].get(k)
            if isinstance(e, dict) and e.get('payload', {}).get('log_id') == cp['log_id'] and e['payload'].get('seq') == 1:
                cp1 = e; break
        if cp1: break
    assert cp1, 'honest cp1 not found'
    cp1_txid = next(t for t, tx in chain['txs'].items() if frame_commit(tx) == content_addr(cp1).hex())
    C0 = ckpt_leaf(0, checkpoint_state_id(cp1['payload']))
    C1 = ckpt_leaf(1, B(ph['checkpoint_state_id']))
    C2 = B(inp['head_inclusion_proof']['hashes'][1])
    honest = (C0.hex() == ph['checkpoints_root'] and
              verify_inclusion(1, 3, C1, [B(h) for h in inp['head_inclusion_proof']['hashes']], B(cp['checkpoints_root'])))
    # seal-chain position of cp1's tx under cp4: cp4 -> cp3 -> cp2 -> cp1
    walk, cur = [], inp['checkpoint_txid']
    for _ in range(3):
        cur = chain['txs'][cur]['inputs'][0]['prev_txid']; walk.append(cur)
    rp_proof = {'leaf_index': 0, 'tree_size': 3, 'hashes': [C1.hex(), C2.hex()]}
    dos = literal_reorg_prev_step(ph, cp_env, cp1, cp1_txid, rp_proof, chain)
    print('\n(a) honest log %s: persisted head seq=%d, presented head cp.seq=%d (vector expects %s)' % (cp['log_id'][:12], ph['max_seq'], cp['seq'], base['expected_verdict']))
    print('    honest history consistent (C0 == persisted root, C(2,csid_2) in cp4 root):', honest)
    print('    cp1 operator-signed:', envelope_sig_ok(cp1, cp['issuer']['role_policy']), '| anchored tx', cp1_txid[:12], 'on cp4 seal-chain walk:', cp1_txid in walk)
    print('    third party adds reorg_prev_checkpoint=cp1 (+txid, +true inclusion proof idx 0) to the ADMIT inputs')
    print('    literal SPEC-05:196 outcome ->', dos)

    # ---- (b) vector contradiction: d19-mc5-cp-reorg-prev-wrong-lid-refuse
    v = cases['d19-mc5-cp-reorg-prev-wrong-lid-refuse']; vi = v['inputs']
    vph = [e['body'] for e in vi['journal']['initial_entries'] if e['kind'] == 'log-head'][0]
    head_active = vi['chain']['blocks'].get(vph['block_hash']) == vph['confirmed_height']
    lit = literal_reorg_prev_step(vph, vi['checkpoint'], vi['reorg_prev_checkpoint'], vi['reorg_prev_checkpoint_txid'],
                                  vi['reorg_prev_checkpoints_proof'], vi['chain'])
    print('\n(b) %s: head on active chain=%s, cp.seq=%d, max_seq=%d, rp.log_id==log_id: %s' % (
        v['id'], head_active, vi['checkpoint']['payload']['seq'], vph['max_seq'],
        vi['reorg_prev_checkpoint']['payload']['log_id'] == vi['checkpoint']['payload']['log_id']))
    print('    literal SPEC-05:196 outcome ->', lit, '| vector expects', v['expected_verdict'], v['expected_refusal'])

    # ---- (c) d17-mut-log-reorg-wrong-seq-prev-refuse cannot detect closure-first implementations
    w = cases['d17-mut-log-reorg-wrong-seq-prev-refuse']; wi = w['inputs']
    wph = list(wi['journal']['log_heads'].values())[0]
    eq = checkpoint_state_id(wi['reorg_prev_checkpoint']['payload']).hex() == wph['checkpoint_state_id']
    print('\n(c) %s: rp.seq=%d max_seq=%d, csid(rp)==prev_head.csid: %s -> literal closure rule cannot fire; vector is non-discriminating' % (
        w['id'], wi['reorg_prev_checkpoint']['payload']['seq'], wph['max_seq'], eq))

    ok = (not binds and closure_lines and honest and dos.startswith('LOG_COMPROMISED') and cp1_txid in walk
          and lit.startswith('LOG_COMPROMISED') and v['expected_refusal'] == 'CHAIN_FRAME_INVALID' and eq)
    if ok:
        print('\nRESULT: CONFIRMED')
        print('reason: unbound reorg_prev lets a third party force durable LOG_COMPROMISED on an honest log; literal text yields LOG_COMPROMISED where canonical vector expects CHAIN_FRAME_INVALID')
        sys.exit(0)
    print('\nRESULT: NOT-CONFIRMED')
    print('reason: binding present or literal outcome matches vectors')
    sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        import traceback; traceback.print_exc()
        print('RESULT: ERROR', repr(e)); sys.exit(2)

#!/usr/bin/env python3
"""Slice C (task 3): clean-room derivation of every stateful jump / reorg / reorg_prev_checkpoint vector from the
draft.22 text alone (SPEC-05:177 post-reorg stop rule, :189-:199 stateful rules, :195 RFC 9162 edge rules,
:196/:197 reorg_prev binding-before-state-id order).  No implementation code is read.

Scope: log_checkpoint vectors (top-level inputs) and multi_step_journal log_checkpoint steps whose journal holds a
persisted head for cp.log_id and which carry catch-up fields, jump by >= 2, have empty peaks with max_seq > 1, or an
orphaned prev_head.  Signature checks: SignatureSet over H_tag(type, JCS(payload)) with policy == issuer.role_policy
(name-history role resolution is not re-derived; all scoped vectors use the head's own issuer pin).
Prints derived vs expected outcome and the rule that fired.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402
import bip340  # noqa: E402

CFI, LC, ADMIT = 'CHAIN_FRAME_INVALID', 'LOG_COMPROMISED', 'ADMIT'


def B(h):
    return bytes.fromhex(h)


class Refuse(Exception):
    def __init__(self, code, why):
        super().__init__(code, why)
        self.code, self.why = code, why


def sig_ok(env):
    pl, ss = env['payload'], env.get('signatures') or {}
    pol = ss.get('policy') or {}
    if pol != pl.get('issuer', {}).get('role_policy'):
        return False
    dg = C.H_tag(pl['type'], C.jcs(pl))
    good = {s['pk'] for s in ss.get('sigs', []) if s['pk'] in pol.get('pks', [])
            and bip340.verify(B(s['pk']), dg, B(s['sig']))}
    return len(good) >= pol.get('m', 1)


def active(chain, txid):
    t = chain.get('txs', {}).get(txid)
    if not t or not t.get('block_hash'):
        return None
    if chain.get('blocks', {}).get(t['block_hash']) != t.get('confirmed_height'):
        return None
    return t


def commit_of(tx):
    o = (tx.get('outputs') or {}).get('0') or {}
    s = o.get('script_pubkey_hex', '')
    if s.startswith('6a05534c4e4b1422') and len(s) == 2 * 42:
        return s[18:18 + 64]
    return None


def well_formed_cp(env):
    try:
        p = env['payload']
        return p['type'] == 'seallink-log-checkpoint/1' and isinstance(p['seq'], int) and 'signatures' in env
    except Exception:
        return False


def authenticate(chain, env, txid):
    t = active(chain, txid)
    if t is None:
        raise Refuse(CFI, 'tx %s not confirmed on active chain' % txid[:8])
    if commit_of(t) != C.content_addr(env).hex():
        raise Refuse(CFI, '0x14 commitment of %s != content_addr' % txid[:8])
    if not sig_ok(env):
        raise Refuse(CFI, 'bad link.<role> signature at %s' % txid[:8])
    return t


def spine(chain, txid, n):
    """Walk n hops back over (prev,1) inputs; returns list of txids [txid, parent, ...] (len n+1) and final input."""
    out = [txid]
    cur = chain['txs'][txid]
    for _ in range(n):
        ins = [i for i in cur.get('inputs', []) if i.get('prev_vout') == 1]
        if len(ins) != 1:
            raise Refuse(CFI, 'walk: no unique vout-1 input at %s' % out[-1][:8])
        prev = ins[0]['prev_txid']
        if active(chain, prev) is None or commit_of(chain['txs'][prev]) is None:
            raise Refuse(CFI, 'walk: %s not an active-chain 0x14 tx' % prev[:8])
        out.append(prev)
        cur = chain['txs'][prev]
    return out, cur.get('inputs', [])


def derive(chain, ph, inp):
    cpe = inp['checkpoint']
    cp = cpe['payload']
    cptx = inp['checkpoint_txid']
    authenticate(chain, cpe, cptx)
    seq, ms = cp['seq'], ph['max_seq']
    orphaned = chain.get('blocks', {}).get(ph['block_hash']) != ph.get('confirmed_height')
    peaks = ph.get('checkpoints_peaks')
    rp = inp.get('reorg_prev_checkpoint')
    # ---- SPEC-05:177 UTXO walk incl. post-reorg stop rule
    if seq < ms:
        raise Refuse(CFI, 'stale seq < max_seq (:199)')
    if not orphaned and seq > ms:
        sp, _ = spine(chain, cptx, seq - ms)
        if sp[-1] != ph['checkpoint_txid']:
            raise Refuse(CFI, 'walk did not reach prev_head tx in hops == seq - max_seq (:177)')
    elif orphaned and seq > ms:
        sp, ins = spine(chain, cptx, seq - 1)
        g = cp['genesis_seal_outpoint']
        if not any(i.get('prev_txid') == g['txid'] and i.get('prev_vout') == g['vout'] for i in ins):
            raise Refuse(CFI, 'orphaned walk did not reach genesis_seal_outpoint in seq-1 hops (:177)')
    if seq == ms:
        if C.checkpoint_state_id(cp).hex() != ph['checkpoint_state_id']:
            raise Refuse(LC, 'same-seq csid mismatch (:198)')
        return 'same-seq idempotent/re-anchor (:198)'
    jump = seq >= ms + 2 or (not peaks and ms > 1) or orphaned
    # ---- reorg_prev binding-before-comparison (:197), also when merely presented on a forward advance (:196)
    if orphaned or rp is not None:
        if rp is None or not well_formed_cp(rp):
            raise Refuse(CFI, 'reorg_prev (1) missing/wire-invalid (:197)')
        rpl = rp['payload']
        if (rpl.get('log_id'), rpl.get('role'), rpl.get('seq')) != (cp['log_id'], cp['role'], ms):
            raise Refuse(CFI, 'reorg_prev (2) log_id/role/seq binding (:197)')
        rptx = inp['reorg_prev_checkpoint_txid']
        authenticate(chain, rp, rptx)
        sp_rp, ins_rp = spine(chain, rptx, rpl['seq'] - 1)       # (3) seal-chain anchor position of reorg_prev
        g = rpl['genesis_seal_outpoint']
        if rpl['seq'] >= 1 and not any(i.get('prev_txid') == g['txid'] and i.get('prev_vout') == g['vout'] for i in ins_rp):
            raise Refuse(CFI, 'reorg_prev (3) seal-chain anchor position (:197)')
        sp_cp, _ = spine(chain, cptx, seq - rpl['seq'])
        if sp_cp[-1] != rptx:
            raise Refuse(CFI, 'reorg_prev (3) not on cp seal chain at seq position (:197)')
        prf = inp['reorg_prev_checkpoints_proof']
        if (prf['leaf_index'], prf['tree_size']) != (rpl['seq'] - 1, seq - 1):
            raise Refuse(CFI, 'reorg_prev (4) proof leaf_index/tree_size binding (:197)')
        leaf = C.ckpt_leaf(rpl['seq'] - 1, C.checkpoint_state_id(rpl))
        if not C.verify_inclusion(prf['leaf_index'], prf['tree_size'], leaf, [B(h) for h in prf['hashes']], B(cp['checkpoints_root'])):
            raise Refuse(CFI, 'reorg_prev (4) RFC 9162 inclusion fails (:197)')
        if C.checkpoint_state_id(rpl).hex() != ph['checkpoint_state_id']:
            raise Refuse(LC, 'bound reorg_prev csid != prev_head csid (:197)')
        rcp = inp.get('reorg_prev_consistency_proof')
        if ms > 1 or rcp is not None:
            if rcp is None:
                raise Refuse(CFI, 'reorg_prev_consistency_proof missing (:197)')
            if (rcp['first'], rcp['second']) != (ms - 1, seq - 1) or not C.verify_consistency_spec(
                    ms - 1, seq - 1, B(ph['checkpoints_root']), B(cp['checkpoints_root']), [B(h) for h in rcp['hashes']]):
                raise Refuse(CFI, 'reorg_prev_consistency_proof invalid (:197)')
        if cp['cumulative_entries_count'] < ph['cumulative_entries_count'] + cp['batch_count']:
            raise Refuse(LC, 'cumulative_entries_count reset (:197)')
    elif jump:
        hip = inp.get('head_inclusion_proof')
        if hip is None:
            raise Refuse(CFI, 'head_inclusion_proof missing (:196)')
        leaf = C.ckpt_leaf(ms - 1, B(ph['checkpoint_state_id']))
        if (hip['leaf_index'], hip['tree_size']) != (ms - 1, seq - 1) or not C.verify_inclusion(
                ms - 1, seq - 1, leaf, [B(h) for h in hip['hashes']], B(cp['checkpoints_root'])):
            raise Refuse(CFI, 'head_inclusion_proof invalid (:196)')
        if ms > 1:
            hcp = inp.get('head_consistency_proof')
            if hcp is None:
                raise Refuse(CFI, 'head_consistency_proof missing (:196)')
            if (hcp['first'], hcp['second']) != (ms - 1, seq - 1) or not C.verify_consistency_spec(
                    ms - 1, seq - 1, B(ph['checkpoints_root']), B(cp['checkpoints_root']), [B(h) for h in hcp['hashes']]):
                raise Refuse(CFI, 'head_consistency_proof invalid (:196)')
        if cp['cumulative_entries_count'] < ph['cumulative_entries_count'] + cp['batch_count']:
            raise Refuse(LC, 'cumulative_entries_count reset (:196)')
    # ---- consecutive increment rules (:190-:193), for active AND orphaned-with-matching-reorg_prev heads
    if seq == ms + 1:
        if cp.get('prev_checkpoint_id') != ph['checkpoint_state_id']:
            raise Refuse(LC, 'consecutive (1) prev_checkpoint_id (:191)')
        if cp['cumulative_entries_count'] != ph['cumulative_entries_count'] + cp['batch_count']:
            raise Refuse(LC, 'consecutive (2) cumulative_entries_count (:192)')
        pk = ph.get('checkpoints_peaks')
        if pk is not None and len(pk) == bin(ms - 1).count('1'):
            r, _ = C.append_rfc9162_leaf([B(x) for x in pk], ms - 1, C.ckpt_leaf(ms - 1, B(ph['checkpoint_state_id'])))
            if r != B(cp['checkpoints_root']):
                raise Refuse(LC, 'consecutive (3) tracked peaks append (:193)')
    return 'all stateful rules pass'


def heads(j):
    out = {}
    if isinstance(j, dict):
        for lid, h in (j.get('log_heads') or {}).items():
            out[lid] = h
        for e in j.get('initial_entries') or []:
            if isinstance(e, dict) and e.get('kind') == 'log-head':
                out[e['body'].get('log_id')] = e['body']
    return out


def main():
    doc = C.load_json('vectors/security-conformance.json')
    res = []
    for c in doc['cases']:
        inp = c['inputs']
        items = []
        if c['runner'] == 'log_checkpoint':
            items.append((c['id'], inp, inp.get('chain'), c['expected_verdict'], c.get('expected_refusal')))
        elif c['runner'] == 'multi_step_journal':
            for i, s in enumerate(inp.get('steps') or []):
                if s.get('kind') == 'log_checkpoint':
                    items.append(('%s#step%d' % (c['id'], i), s, s.get('chain'), s.get('want_verdict'), s.get('want_refusal')))
        hs = heads(inp.get('journal'))
        for cid, x, chain, ev, er in items:
            cpe = x.get('checkpoint')
            if not isinstance(cpe, dict) or not isinstance(cpe.get('payload'), dict) or chain is None:
                continue
            ph = hs.get(cpe['payload'].get('log_id'))
            if ph is None or 'trusted_epoch_anchor' in x or x.get('predecessor_chain'):
                continue
            seq, ms = cpe['payload'].get('seq'), ph.get('max_seq')
            orph = chain.get('blocks', {}).get(ph.get('block_hash')) != ph.get('confirmed_height')
            has = any(k in x for k in ('reorg_prev_checkpoint', 'head_inclusion_proof', 'head_consistency_proof',
                                       'reorg_prev_consistency_proof'))
            if not (has or orph or (isinstance(seq, int) and seq >= ms + 2) or (not ph.get('checkpoints_peaks') and ms > 1)):
                continue
            try:
                why = derive(chain, ph, x)
                got, code = ADMIT, ''
            except Refuse as r:
                got, code, why = 'REFUSE', r.code, r.why
            except Exception as e:  # malformed fixture
                got, code, why = 'ERROR', '', repr(e)[:80]
            exp_code = er or ''
            match = (got == ev and (got != 'REFUSE' or code == exp_code))
            res.append((cid, ev, exp_code, got, code, match, why, orph))
    for cid, ev, ec, got, code, m, why, orph in res:
        print('%-5s %-70s exp=%-6s %-20s got=%-6s %-20s orphaned=%-5s %s' % ('OK' if m else 'DIFF', cid[:70], ev, ec, got, code, orph, why))
    n_ok = sum(1 for r in res if r[5])
    print('SUMMARY: %d/%d stateful jump/reorg vectors derived from SPEC-05 text alone match the expected outcome' % (n_ok, len(res)))
    return 0 if n_ok == len(res) else 1


if __name__ == '__main__':
    sys.exit(main())

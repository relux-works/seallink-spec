#!/usr/bin/env python3
"""Task 4 spot-check: derive the expected verdict of selected 0x14-runner cases from SPEC-05 / PROFILE text using
clean-room primitives for the DECISIVE condition of each case (all other pipeline steps assumed to pass; that
assumption is stated per row). Prints MATCH / DIFF / UNDERIVABLE per case. Run from repo root."""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import (checkpoint_state_id, content_addr, compute_log_id, ckpt_leaf, append_rfc9162_leaf,
                            verify_inclusion, verify_consistency, jcs, smt_verify)
from sigcheck import envelope_sig_ok

def B(h): return bytes.fromhex(h)
rows = []
def out(cid, exp, derived, basis):
    st = 'MATCH' if derived == exp else ('UNDERIVABLE' if derived.startswith('?') else 'DIFF')
    rows.append((cid, exp, derived, st, basis))
    print('%-11s %-66s exp=%-30s derived=%-30s | %s' % (st, cid, exp, derived, basis))

def E(c): return c['expected_verdict'] + ('/' + c['expected_refusal'] if c['expected_refusal'] else '')
def head(inp):
    j = inp.get('journal') or {}
    hs = list((j.get('log_heads') or {}).values()) + [e['body'] for e in j.get('initial_entries', []) if e.get('kind') == 'log-head']
    return hs[0] if hs else None

d = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
C = {c['id']: c for c in d['cases']}

# --- stateful consecutive / jump rules (SPEC-05:190-197)
c = C['d21-fix02-log-seq-plus1-equivocated-checkpoints-root-compromised']; i = c['inputs']; p = i['checkpoint']['payload']; ph = head(i)
r, _ = append_rfc9162_leaf([B(x) for x in ph['checkpoints_peaks']], ph['max_seq'] - 1, ckpt_leaf(ph['max_seq'] - 1, B(ph['checkpoint_state_id'])))
out(c['id'], E(c), 'REFUSE/LOG_COMPROMISED' if (envelope_sig_ok(i['checkpoint'], p['issuer']['role_policy']) and r.hex() != p['checkpoints_root']) else 'ADMIT',
    'SPEC-05:193-194 tracked-peaks append mismatch on operator-signed seq+1')
c = C['d20-fix10-non-reorg-jump-count-reset-refuse']; i = c['inputs']; p = i['checkpoint']['payload']; ph = head(i)
out(c['id'], E(c), 'REFUSE/LOG_COMPROMISED' if p['cumulative_entries_count'] < ph['cumulative_entries_count'] + p['batch_count'] else 'ADMIT',
    'SPEC-05:196 cumulative_entries_count reset on jump')

# --- Mode 4 raw (SPEC-05:219-225)
def mode4_raw(c):
    f = c['inputs']['fraud']; cpp = f['cp_prev']['payload']; raw = B(f['cp_next_raw_hex'])
    tx = c['inputs']['chain']['txs'][f['cp_next_txid']]
    spends = any(x['prev_txid'] == f['cp_prev_txid'] and x['prev_vout'] == 1 for x in tx['inputs'])
    commit = tx['outputs']['0']['script_pubkey_hex'][18:82] == hashlib.sha256(raw).hexdigest()
    if cpp['terminal']:
        if 'handover_next_policy' not in cpp:
            return 'REFUSE/CHAIN_FRAME_INVALID', 'terminal permanent-EOL cp_prev: no handover -> never close L1 (SPEC-05:224)'
        L2 = compute_log_id(cpp['network'], cpp['genesis'], cpp['role'], cpp['issuer']['name'], cpp['issuer']['registration'],
                            {'txid': f['cp_prev_txid'], 'vout': cpp['handover_next_vout']}, cpp['log_id'], cpp['denials_root']).hex()
        try:
            o = json.loads(raw); zombie = o['payload'].get('log_id') == cpp['log_id']
        except Exception:
            zombie = False
        if not zombie and f['log_id'] != L2:
            return 'REFUSE/CHAIN_FRAME_INVALID', 'fraud.log_id != derived L2 (SPEC-05:224)'
    try:
        o = json.loads(raw); pl = o['payload']
        lawful = (jcs(o) == raw and envelope_sig_ok(o, pl['issuer']['role_policy']) and pl['seq'] == (1 if cpp['terminal'] else cpp['seq'] + 1)
                  and (cpp['terminal'] or pl.get('prev_checkpoint_id') == checkpoint_state_id(cpp).hex())
                  and (not cpp['terminal'] or (pl.get('predecessor_log_id') == cpp['log_id'] and pl.get('predecessor_terminal_denials_root') == cpp['denials_root'] and pl['denials_root'] == cpp['denials_root'])))
    except Exception:
        lawful = False
    if not (spends and commit):
        return 'REFUSE/CHAIN_FRAME_INVALID', 'cp_next_tx does not spend (cp_prev,1) with sha256(raw)'
    return ('REFUSE/CHAIN_FRAME_INVALID', 'raw successor 100% lawful (SPEC-05:225)') if lawful else ('ADMIT', 'raw successor fails a successor invariant -> convict (SPEC-05:225)')
for cid in ('d21-fix03-mode4-schema-valid-forged-sig-convicts-admit', 'd21-fix03-mode4-schema-valid-lawful-successor-refuse',
            'd21-fix28-m4raw-ho-pred-dr', 'd21-fix28-m4raw-zombie-perm-eol', 'd21-fix28-m4raw-zombie-l1-payload'):
    v, why = mode4_raw(C[cid]); out(cid, E(C[cid]), v, why)

# --- Mode 3 cross-handover delta (SPEC-05:212-216)
for cid in ('d21-fix06-mode3-cross-handover-l0-l1-l2-exact-delta-valid-refuse', 'd21-fix06-mode3-cross-handover-l0-l1-l2-delta-plus1-fraud-admit'):
    f = C[cid]['inputs']['fraud']; A = f['cp_a']['payload']; Bp = f['cp_b']['payload']
    pcs = [x['checkpoint']['payload'] for x in f['predecessor_chain']]
    tails = {x['log_id']: x['seq'] for x in pcs if x['terminal']}
    mids = [x for x in pcs if x['log_id'] not in (A['log_id'], Bp['log_id'])]
    delta = (tails.get(A['log_id'], A['seq']) - A['seq']) + sum(tails[x['log_id']] - 1 for x in mids) + (Bp['seq'] - 1)
    ra, rb = f['rec_a']['payload'], f['rec_b']['payload']
    viol = (rb['state_seq'] != ra['state_seq'] + 1 or rb.get('prev_record_id') != content_addr(f['rec_a']).hex()) if delta == 1 else rb['state_seq'] > ra['state_seq'] + delta
    out(cid, E(C[cid]), 'ADMIT' if viol else 'REFUSE/CHAIN_FRAME_INVALID', 'cross-handover delta=%d, state_seq %d->%d' % (delta, ra['state_seq'], rb['state_seq']))

# --- Mode 3 0x0b(role) back-date guard (SPEC-05:217 iii)
for cid in ('d21-fix05-mode3-post-hb-backdated-0x0b-non-convicting-refuse', 'd21-fix05-mode3-pre-hb-0x0b-convicting-admit'):
    i = C[cid]['inputs']; f = i['fraud']; ch = i['chain']
    h_b = ch['txs'][f['cp_b_txid']]['confirmed_height']; h_intro = ch['txs'][f['rec_b_inclusion']['checkpoint_txid']]['confirmed_height']
    brk = [(u['confirmed_height'], int.from_bytes(B(u['opreturn_hex'][82:98]), 'little')) for n in ch['names'].values() for u in n.get('updates', [])
           if u.get('opreturn_hex', '').startswith('6a05534c4e4b0b')]
    conv = any(inc <= h_intro and hc <= h_intro for inc, hc in brk)
    out(cid, E(C[cid]), 'ADMIT' if conv else 'REFUSE/CHAIN_FRAME_INVALID', '0x0b (inc_h,h_c)=%s vs h_intro=%d (h_b=%d)' % (brk, h_intro, h_b))

# --- TrustedEpochAnchor (SPEC-05:155-160)
def tea_case(cid):
    i = C[cid]['inputs']; t = i['trusted_epoch_anchor']; p = i['checkpoint']['payload']; ch = i['chain']
    if (t.get('predecessor_log_id') is not None) != (t['log_id'] != t['root_log_id']):
        return 'REFUSE/CHAIN_FRAME_INVALID', 'predecessor_* present iff log_id != root_log_id violated (SPEC-05:155)'
    # walk from cp: does it encounter anchor.checkpoint_txid at rem == anchor.seq ?
    if t['log_id'] == p['log_id']:
        if p['seq'] <= t['seq'] and i['checkpoint_txid'] != t['checkpoint_txid']:
            return 'REFUSE/CHAIN_FRAME_INVALID', 'non-exact checkpoint with p.seq <= anchor.seq (SPEC-05:158)'
        cur = p['prev_log_outpoint']['txid']; seq = p['seq'] - 1
        while seq > t['seq'] and cur in ch['txs']:
            cur = ch['txs'][cur]['inputs'][0]['prev_txid']; seq -= 1
        return ('ADMIT', 'anchor encountered') if cur == t['checkpoint_txid'] else ('REFUSE/CHAIN_FRAME_INVALID', 'walk misses configured anchor (SPEC-05:157)')
    lineage = {p['log_id'], p.get('predecessor_log_id')}
    if t['log_id'] not in lineage:
        return 'REFUSE/CHAIN_FRAME_INVALID', 'configured anchor not in lineage -> missed (SPEC-05:157)'
    return '?', 'multi-hop'
for cid in ('d21-fix04-tea-walk-must-encounter-anchor-refuse', 'd21-fix28-bnd-tea-seq-eq-cp-refuse', 'd21-fix28-tea-mismatched-log-id-refuse',
            'd21-fix28-tea-root-equals-log-with-predecessor-refuse'):
    v, why = tea_case(cid); out(cid, E(C[cid]), v, why)
c = C['d21-fix04-multihop-tea-l0-0x0b-log-seal-freezes-l2-refuse']; i = c['inputs']; t = i['trusted_epoch_anchor']; p = i['checkpoint']['payload']
frz = [int.from_bytes(B(u['opreturn_hex'][82:98]), 'little') for n in i['chain']['names'].values() for u in n.get('updates', []) if u.get('opreturn_hex', '').startswith('6a05534c4e4b0b')]
h_cp = i['chain']['txs'][i['checkpoint_txid']]['confirmed_height']
out(c['id'], E(c), 'REFUSE/CRED_ISSUER_CLOSED' if any(hc <= h_cp for hc in frz) and t['root_log_id'] != t['log_id'] else 'ADMIT',
    '0x0b(log_seal) h_c=%s on root_log_id lineage, h_cp=%d (SPEC-05:160)' % (frz, h_cp))
c = C['d21-fix28-log-freeze-exact-hc-allows-rollback-admit']; i = c['inputs']; ph = head(i); p = i['checkpoint']['payload']
hc = [int.from_bytes(B(u['opreturn_hex'][82:98]), 'little') for n in i['chain']['names'].values() for u in n.get('updates', []) if u.get('opreturn_hex', '').startswith('6a05534c4e4b0b')][0]
h_cp = i['chain']['txs'][i['checkpoint_txid']]['confirmed_height']
out(c['id'], E(c), 'ADMIT' if ph['confirmed_height'] >= hc and h_cp < hc and p['seq'] < ph['max_seq'] else 'REFUSE/CHAIN_FRAME_INVALID',
    'freeze rollback (c): prev_head.h=%d >= h_c=%d, cp h=%d < h_c (SPEC-05:110)' % (ph['confirmed_height'], hc, h_cp))

# --- Gatekeeper (PROFILE-artifact-v1 §2.4)
c = C['d21-fix26-gatekeeper-absent-notary-log-id-mismatch-refuse']; pol = c['inputs']['policy']; t = c['inputs']['ticket']
undis = [n for n in pol['trusted_notaries'] if n.get('log_id') and not any(e['notary_act']['payload'].get('log_id') == n['log_id'] for e in t['notarizations'])]
covered = [n for n in undis if any(a['log_id'] == n['log_id'] or a['head_checkpoint']['payload']['log_id'] == n['log_id'] for a in t.get('absent_notary_proofs', []))]
out(c['id'], E(c), 'REFUSE/TICKET_PROOF_INVALID' if pol['mode'] == 'hardened' and len(covered) < len(undis) else 'ADMIT',
    'hardened: pinned log_id %s not discharged by any absent proof whose lineage includes it' % [n['log_id'][:8] for n in undis])
c = C['d21-fix26-gatekeeper-global-deny-wins-over-pass-refuse']; t = c['inputs']['ticket']
fails = [cl for e in t['notarizations'] for cl in e['notary_act']['payload']['details']['claims'] if cl['verdict'] == 'fail']
out(c['id'], E(c), 'REFUSE/ARTIFACT_POLICY_DENIED' if fails else 'ADMIT', 'global deny-wins on "fail" (PROFILE §2.4)')

# --- reorg_prev family (SPEC-05:177, 190, 196-197) -- literal reading
c = C['d19-mc5-cp-reorg-prev-wrong-lid-refuse']; i = c['inputs']; ph = head(i); rp = i['reorg_prev_checkpoint']
lit = 'REFUSE/LOG_COMPROMISED' if (envelope_sig_ok(rp, i['checkpoint']['payload']['issuer']['role_policy']) and checkpoint_state_id(rp['payload']).hex() != ph['checkpoint_state_id']) else 'ADMIT'
out(c['id'], E(c), lit, 'literal SPEC-05:196: operator-signed csid mismatch on reorg_prev -> durable LOG_COMPROMISED (no log_id binding stated)')
c = C['d17-mut-log-reorg-same-state-id-admit']; i = c['inputs']; ph = head(i)
reach = i['checkpoint']['payload']['prev_log_outpoint']['txid'] == ph['checkpoint_txid']
out(c['id'], E(c), 'ADMIT' if reach else 'REFUSE/CHAIN_FRAME_INVALID', 'literal SPEC-05:177 walk must reach exact prev_head.next_log_outpoint (orphaned txid %s.. re-broadcast as %s..)' % (ph['checkpoint_txid'][:8], i['reorg_prev_checkpoint_txid'][:8]))
c = C['d17-mut-log-reorg-wrong-seq-prev-refuse']
out(c['id'], E(c), '?CHAIN_FRAME_INVALID only via unstated walk/seq rule', 'csid(rp)==prev_head.csid by construction; no stated seq binding (SPEC-05:196-197)')

n = len(rows); m = sum(r[3] == 'MATCH' for r in rows)
print('SUMMARY: %d spot-checked cases (+9 in check_d21_cons_cases.py): %d MATCH, %d DIFF, %d UNDERIVABLE' % (
    n, m, sum(r[3] == 'DIFF' for r in rows), sum(r[3] == 'UNDERIVABLE' for r in rows)))

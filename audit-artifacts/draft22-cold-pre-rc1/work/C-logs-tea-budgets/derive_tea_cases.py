#!/usr/bin/env python3
"""Slice C (task 1): clean-room derivation of the log_checkpoint TrustedEpochAnchor vectors (d22-fix04-*, plus the
d19-mc5-pred-tea-* exact-anchor-match family) from SPEC-05 §6 text only (:155-:162, :174, :177, :186, :107).

Rules implemented (text order per RUNNERS verify_log_checkpoint row):
  TEA validation (:156): closed schema + ancestor endpoint/exclusion invariants + predecessor_* iff log_id != root_log_id
  closures & 0x0b(log_seal) over the known lineage (:160)  [re-run after prefix retention]
  handover walk head -> predecessor_chain (newest-to-oldest) with mandatory TEA encounter (:157), exact anchor match
  (:158), cold terminal-TEA handover check (gso == (anchor.checkpoint_txid, handover_next_vout), vout-1 spk ==
  compile(handover_next_policy), ptdr == anchor.denials_root) (:155/:174/:186), compact-TEA prefix retention to
  root_log_id (:157), trailing-entry rejection (:162), expected_log_id membership (:157/:164), log_id recomputation.
Signature check: SignatureSet over H_tag(type, JCS(payload)), policy == issuer.role_policy.
"""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402
import bip340  # noqa: E402
from wirelib import validator_for_target  # noqa: E402

CFI, LC, CIC = 'CHAIN_FRAME_INVALID', 'LOG_COMPROMISED', 'CRED_ISSUER_CLOSED'
TEA_V = validator_for_target('schemas/log.schema.json#/$defs/TrustedEpochAnchor')
# READING: 'literal'  = prefix retention ONLY below a compact TEA (SPEC-05:157 wording), entries below a TEA that carries
#                       ancestor_log_ids are trailing unused entries (:162); a retained prefix must reach root_log_id;
#          'lenient'  = prefix retention below ANY TEA; a partial genuine prefix is retained without reaching the root.
READING = 'literal'


class Refuse(Exception):
    def __init__(self, code, why):
        super().__init__(code, why)
        self.code, self.why = code, why


def B(h):
    return bytes.fromhex(h)


def p2wpkh_spk(pk_hex):
    h160 = hashlib.new('ripemd160', hashlib.sha256(B(pk_hex)).digest()).hexdigest()
    return '0014' + h160


def compile_policy(pol):
    if pol.get('kind') == 'key':
        return p2wpkh_spk(pol['pk'])
    return None  # only P2WPKH appears in the scoped vectors


def sig_ok(env):
    pl, ss = env['payload'], env.get('signatures') or {}
    pol = ss.get('policy') or {}
    if pol != pl.get('issuer', {}).get('role_policy'):
        return False
    dg = C.H_tag(pl['type'], C.jcs(pl))
    good = {s['pk'] for s in ss.get('sigs', []) if s['pk'] in pol.get('pks', [])
            and bip340.verify(B(s['pk']), dg, B(s['sig']))}
    return len(good) >= pol.get('m', 1)


def anchored(chain, env, txid):
    t = chain.get('txs', {}).get(txid)
    if not t or chain.get('blocks', {}).get(t.get('block_hash')) != t.get('confirmed_height'):
        raise Refuse(CFI, 'tx %s not on active chain' % txid[:8])
    s = ((t.get('outputs') or {}).get('0') or {}).get('script_pubkey_hex', '')
    if not (s.startswith('6a05534c4e4b1422') and s[18:82] == C.content_addr(env).hex()):
        raise Refuse(CFI, '0x14 commitment mismatch at %s' % txid[:8])
    if not sig_ok(env):
        raise Refuse(CFI, 'signature at %s' % txid[:8])
    return t


def validate_tea(t):
    errs = list(TEA_V.iter_errors(t))
    if errs:
        raise Refuse(CFI, 'TEA schema: ' + errs[0].message[:60])
    has_pred = 'predecessor_log_id' in t
    if (t['log_id'] != t['root_log_id']) != has_pred:
        raise Refuse(CFI, 'TEA predecessor_* iff log_id != root_log_id')
    anc = t.get('ancestor_log_ids')
    if anc is not None:
        if anc[0] != t['root_log_id'] or anc[-1] != t['predecessor_log_id'] or t['log_id'] in anc:
            raise Refuse(CFI, 'TEA ancestor_log_ids endpoint/exclusion')


def lid_of(pl, ptdr=None):
    return C.log_id_of_payload(pl, ptdr)


def freeze_hit(chain, issuer, lids, h_cp):
    nm = chain.get('names', {}).get(issuer['name'])
    if not nm:
        return None
    for u in nm.get('updates', []):
        tx = chain.get('txs', {}).get(u.get('txid'))
        if not tx:
            continue
        s = ((tx.get('outputs') or {}).get('1') or {}).get('script_pubkey_hex', '')
        if not (s.startswith('6a05534c4e4b0b2a') and len(s) == 100):
            continue
        pl = B(s[16:])
        td, h_c = pl[1:33].hex(), int.from_bytes(pl[33:41], 'little')
        ni = u.get('prev_input') or {}
        base = {'type': 'seallink-credential-break/1', 'genesis': chain['genesis'],
                'issuer': {'name': issuer['name'], 'registration': issuer['registration']}, 'role': 'log_seal',
                'name_input': {'txid': ni.get('txid'), 'vout': ni.get('vout')}, 'h_c': h_c}
        cands = [base] + [dict(base, log_id=l) for l in lids]
        if any(C.H_tag('seallink-credential-break/1', C.jcs(d)).hex() == td for d in cands) and h_cp >= h_c:
            return h_c
    return None


def closures(journal):
    out = set()
    for e in (journal or {}).get('initial_entries') or []:
        b = e.get('body', {}) if isinstance(e, dict) else {}
        s = b.get('subject') or {}
        if e.get('kind') == 'closure' and s.get('subject_kind') == 'log' and b.get('cause') == LC:
            out.add(s.get('log_id'))
    return out


def derive(inp):
    chain, tea, cpe, cptx = inp['chain'], inp['trusted_epoch_anchor'], inp['checkpoint'], inp['checkpoint_txid']
    pc = inp.get('predecessor_chain') or []
    validate_tea(tea)
    head = cpe['payload']
    if (head['issuer']['name'], head['issuer']['registration']) != (tea['issuer_name'], tea['issuer_registration']):
        raise Refuse(CFI, 'TEA issuer (name, registration) != checkpoint issuer (:169)')
    lineage = {head['log_id'], tea['log_id'], tea['root_log_id']}
    if 'predecessor_log_id' in tea:
        lineage.add(tea['predecessor_log_id'])
    lineage.update(tea.get('ancestor_log_ids') or [])
    closed = closures(inp.get('journal'))
    if closed & lineage:
        raise Refuse(LC, 'durable closure on lineage lid %s' % sorted(x[:8] for x in closed & lineage))
    hcp = anchored(chain, cpe, cptx)
    h_cp = hcp['confirmed_height']
    fz = freeze_hit(chain, head['issuer'], lineage, h_cp)
    if fz is not None:
        raise Refuse(CIC, '0x0b(log_seal) on lineage, h_c=%d <= h_cp' % fz)
    # ---- handover walk (head seq 1 with predecessor) or same-log continuation
    if head['log_id'] == tea['log_id']:                       # same-log anchor (:158)
        if head['seq'] <= tea['seq']:
            if not (head['seq'] == tea['seq'] and C.checkpoint_state_id(head).hex() == tea['checkpoint_state_id']
                    and cptx == tea['checkpoint_txid']):
                raise Refuse(CFI, 'non-exact checkpoint on anchor.log_id with seq <= anchor.seq (:158)')
            return 'exact anchor match'
        if tea['terminal']:
            raise Refuse(CFI, 'same-log continuation past a terminal anchor (:158)')
        cur, rem = hcp, head['seq']
        while rem > tea['seq']:
            ins = [i for i in cur['inputs'] if i.get('prev_vout') == 1]
            if len(ins) != 1:
                raise Refuse(CFI, 'walk break')
            prev = ins[0]['prev_txid']
            rem -= 1
            if prev == tea['checkpoint_txid']:
                break
            cur = chain['txs'].get(prev) or {}
        if prev != tea['checkpoint_txid'] or rem != tea['seq']:
            raise Refuse(CFI, 'rem != anchor.seq at anchor (:158)')
        return 'same-log anchor reached with rem == anchor.seq'
    cur, i, seen, pred_ptdr = head, 0, False, None
    while True:
        P = cur.get('predecessor_log_id')
        if P is None:
            break
        entry = pc[i] if i < len(pc) else None
        if (P == tea['log_id'] and not seen and entry is not None and not tea['terminal']
                and entry['checkpoint_txid'] != tea['checkpoint_txid']):
            ep = entry['checkpoint']['payload']                 # :159 non-terminal anchor(L, seq=a) -> L(seq=s, terminal)
            if ep['log_id'] != P or not ep['terminal'] or ep['seq'] <= tea['seq']:
                raise Refuse(CFI, 'non-terminal anchor: predecessor terminal entry mismatch (:158/:159)')
            t = anchored(chain, entry['checkpoint'], entry['checkpoint_txid'])
            rem = ep['seq']
            while rem > tea['seq']:
                ins = [x for x in t['inputs'] if x.get('prev_vout') == 1]
                if len(ins) != 1:
                    raise Refuse(CFI, 'walk break to non-terminal anchor')
                prev, rem = ins[0]['prev_txid'], rem - 1
                if prev == tea['checkpoint_txid']:
                    break
                t = chain['txs'].get(prev) or {}
            if prev != tea['checkpoint_txid'] or rem != tea['seq']:
                raise Refuse(CFI, 'rem != anchor.seq at non-terminal anchor (:158)')
            if cur['genesis_seal_outpoint'] != {'txid': entry['checkpoint_txid'], 'vout': 1}:
                raise Refuse(CFI, 'handover gso mismatch')
            if cur.get('predecessor_terminal_denials_root') != ep['denials_root']:
                raise Refuse(CFI, 'ptdr mismatch (:186)')
            seen = True
            lineage.add(ep['log_id'])
            i += 1
            break
        if P == tea['log_id'] and not seen:
            seen = True
            if entry is not None:                               # presented anchor checkpoint must match exactly
                ep = entry['checkpoint']['payload']
                if (entry['checkpoint_txid'] != tea['checkpoint_txid'] or ep['log_id'] != tea['log_id']
                        or ep['seq'] != tea['seq'] or ep['terminal'] != tea['terminal']
                        or C.checkpoint_state_id(ep).hex() != tea['checkpoint_state_id']
                        or ep['denials_root'] != tea['denials_root'] or ep['role'] != head['role']
                        or (ep['issuer']['name'], ep['issuer']['registration']) != (tea['issuer_name'], tea['issuer_registration'])
                        or ep.get('handover_next_policy') != tea.get('handover_next_policy')):
                    raise Refuse(CFI, 'presented anchor checkpoint != TEA (:158)')
                anchored(chain, entry['checkpoint'], entry['checkpoint_txid'])
            if not tea['terminal'] or 'handover_next_policy' not in tea:
                raise Refuse(CFI, 'cold handover from TEA without handover_next_* (:155)')
            if cur['genesis_seal_outpoint'] != {'txid': tea['checkpoint_txid'], 'vout': tea['handover_next_vout']}:
                raise Refuse(CFI, 'successor gso != anchor handover outpoint (:174)')
            ttx = chain['txs'].get(tea['checkpoint_txid']) or {}
            s0 = ((ttx.get('outputs') or {}).get('0') or {}).get('script_pubkey_hex', '')
            if chain.get('blocks', {}).get(ttx.get('block_hash')) != ttx.get('confirmed_height') or not s0.startswith('6a05534c4e4b14'):
                raise Refuse(CFI, 'anchor.checkpoint_txid is not a confirmed active-chain 0x14 tx (:171/:177)')
            spk = ((ttx.get('outputs') or {}).get('1') or {}).get('script_pubkey_hex')
            if spk != compile_policy(tea['handover_next_policy']):
                raise Refuse(CFI, 'anchor vout 1 spk != compile(handover_next_policy) (:174)')
            if cur.get('predecessor_terminal_denials_root') != tea['denials_root']:
                raise Refuse(CFI, 'ptdr != anchor.denials_root (:186)')
            if lid_of(cur) != cur['log_id']:
                raise Refuse(CFI, 'log_id recomputation')
            if entry is None or i + 1 >= len(pc):   # nothing presented below the anchor: TEA authorizes the rest
                i = i + (entry is not None)
                break
            if READING == 'literal' and tea.get('ancestor_log_ids') is not None and i + 1 < len(pc):
                raise Refuse(CFI, 'entries below a TEA that carries ancestor_log_ids (literal :162 trailing rule)')
            cur, i = entry['checkpoint']['payload'], i + 1
            continue
        if entry is None:
            if seen and READING == 'lenient':
                break
            raise Refuse(CFI, 'missing predecessor entry for %s (must encounter TEA, :157)' % P[:8])
        ep = entry['checkpoint']['payload']
        if ep['log_id'] != P or not ep['terminal'] or 'handover_next_policy' not in ep:
            raise Refuse(CFI, 'predecessor entry mismatch / not handover-terminal')
        anchored(chain, entry['checkpoint'], entry['checkpoint_txid'])
        if cur['genesis_seal_outpoint'] != {'txid': entry['checkpoint_txid'], 'vout': 1}:
            raise Refuse(CFI, 'handover gso mismatch')
        if cur.get('predecessor_terminal_denials_root') != ep['denials_root']:
            raise Refuse(CFI, 'ptdr mismatch (:186)')
        if lid_of(ep) != ep['log_id'] or lid_of(cur) != cur['log_id']:
            raise Refuse(CFI, 'log_id recomputation')
        lineage.add(ep['log_id'])
        cur, i = ep, i + 1
    if not seen:
        raise Refuse(CFI, 'TEA never encountered (:157)')
    if i < len(pc):
        raise Refuse(CFI, 'trailing unused predecessor entries (:162)')
    if cur.get('predecessor_log_id') is None and seen and cur['log_id'] != tea['root_log_id'] and cur is not head:
        raise Refuse(CFI, 'verified bottom root != anchor.root_log_id (:157)')
    # re-run closure/freeze over retained prefix lids
    if closed & lineage:
        raise Refuse(LC, 'durable closure on retained prefix lid')
    fz = freeze_hit(chain, head['issuer'], lineage, h_cp)
    if fz is not None:
        raise Refuse(CIC, '0x0b(log_seal) on retained prefix lid')
    el = inp.get('expected_log_id')
    if el is not None and el not in lineage:
        raise Refuse(CFI, 'expected_log_id not in authorized lineage (:157/:164)')
    er = inp.get('expect_root_log_id')
    if er is not None and er != tea['root_log_id']:
        return 'ADMIT but expect_root_log_id mismatch'
    return 'admit; lineage=%s' % sorted(x[:6] for x in lineage)


def main():
    doc = C.load_json('vectors/security-conformance.json')
    rows = []
    for c in doc['cases']:
        if c['runner'] != 'log_checkpoint' or 'trusted_epoch_anchor' not in c['inputs']:
            continue
        if '--all' not in sys.argv and not (c['id'].startswith('d22-fix04') or c['id'].startswith('d19-mc5-pred-tea')):
            continue
        j = c['inputs'].get('journal') or {}
        if j.get('log_heads') or any(isinstance(e, dict) and e.get('kind') == 'log-head' for e in j.get('initial_entries') or []):
            continue  # warm (persisted log-head) TEA cases are out of this derivation's scope
        try:
            why = derive(c['inputs'])
            got, code = 'ADMIT', ''
        except Refuse as r:
            got, code, why = 'REFUSE', r.code, r.why
        except Exception as e:
            got, code, why = 'ERROR', '', repr(e)[:90]
        ok = got == c['expected_verdict'] and (got != 'REFUSE' or code == c.get('expected_refusal'))
        rows.append((ok, c['id'], c['expected_verdict'], c.get('expected_refusal') or '', got, code, why))
    for ok, cid, ev, ec, got, code, why in rows:
        print('%-4s %-62s exp=%-6s %-20s got=%-6s %-20s %s' % ('OK' if ok else 'DIFF', cid[:62], ev, ec, got, code, why))
    print('SUMMARY: %d/%d %sTEA log_checkpoint vectors derived from SPEC-05 text match' % (
        sum(r[0] for r in rows), len(rows), 'cold ' if '--all' in sys.argv else 'd22-fix04 + d19-mc5-pred-tea '))
    return 0


if __name__ == '__main__':
    sys.exit(main())

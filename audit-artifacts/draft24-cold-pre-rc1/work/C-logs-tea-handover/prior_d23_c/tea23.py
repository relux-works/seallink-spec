#!/usr/bin/env python3
"""Slice C (draft.23): clean-room cold-lineage derivation library for 0x14 log checkpoints.

Written ONLY from the draft.23 normative corpus (no tools/*.py, no implementation code). Adapted from the draft.22
slice C derive_tea_cases.py with the draft.23 rules:
  SPEC-05:155/:156  TEA closed schema + predecessor_* iff log_id != root_log_id + MANDATORY ancestor_log_ids when
                    predecessor_log_id present and != root_log_id + endpoint/exclusion invariants  -> CHAIN_FRAME_INVALID
  SPEC-05:157       mandatory encounter; propagate root_log_id + ancestors; STRICT stop-at-TEA (Pass 1 terminates at
                    cur_pred_lid == anchor.log_id; trailing entries below the TEA -> CHAIN_FRAME_INVALID)
  SPEC-05:158       same-log: rem == anchor.seq, anchor non-terminal; direct continuation p.seq == anchor.seq + 1 spending
                    (anchor.checkpoint_txid, 1): p.prev_checkpoint_id == anchor.checkpoint_state_id (+ anchor.seq == 1:
                    p.checkpoints_root == C_0) else LOG_COMPROMISED; exact anchor match; non-exact p.seq <= anchor.seq
  SPEC-05:159/:162  <= 64 cold hops, trailing unused entries rejected
  SPEC-05:160/:107  closures + 0x0b(log_seal) freeze over EVERY lineage id (unscoped + log-scoped candidate digests)
  SPEC-05:105 + SPEC-02:153 (D23-FIX-07b) owner-authored self-update 0x0b only; custody break -> h_seg; post-break
                    h_c < h_seg inert; post-break log_seal MUST NOT freeze logs with log_root_height < h_seg; persisted
                    log_seal closures carry min_log_root_height
  SPEC-05:164       expected_log_id membership in the authorized lineage
Signature check: SignatureSet over H_tag(type, JCS(payload)), policy == issuer.role_policy (SPEC-01 SL-WIRE-013).
"""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl23 as C  # noqa: E402
import bip340  # noqa: E402
from wirelib import validator_for_target  # noqa: E402

CFI, LC, CIC = 'CHAIN_FRAME_INVALID', 'LOG_COMPROMISED', 'CRED_ISSUER_CLOSED'
TEA_V = validator_for_target('schemas/log.schema.json#/$defs/TrustedEpochAnchor')
PTC_V = validator_for_target('schemas/log.schema.json#/$defs/PredecessorTerminalCheckpoint')
LCP_V = validator_for_target('schemas/log.schema.json#/$defs/LogCheckpoint')
# runner-contract SecurityCase types log_checkpoint inputs.predecessor_chain items as loose objects; validate the inner
# LogCheckpoint + checkpoint_txid (closed PredecessorTerminalCheckpoint validation is selectable for comparison)
STRICT_PTC = False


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
    if isinstance(pol, dict) and pol.get('kind') == 'key':
        return p2wpkh_spk(pol['pk'])
    return None  # only P2WPKH handover/next policies appear in the scoped vectors


def sig_ok(env):
    pl, ss = env['payload'], env.get('signatures') or {}
    pol = ss.get('policy') or {}
    if pol != pl.get('issuer', {}).get('role_policy'):
        return False
    dg = C.H_tag(pl['type'], C.jcs(pl))
    good = {s['pk'] for s in ss.get('sigs', []) if s['pk'] in pol.get('pks', [])
            and bip340.verify(B(s['pk']), dg, B(s['sig']))}
    return len(good) >= pol.get('m', 1)


def tx_active(chain, txid):
    t = chain.get('txs', {}).get(txid)
    if not t or chain.get('blocks', {}).get(t.get('block_hash')) != t.get('confirmed_height'):
        return None
    return t


def anchored(chain, env, txid):
    t = tx_active(chain, txid)
    if t is None:
        raise Refuse(CFI, 'tx %s not on active chain' % txid[:8])
    s = ((t.get('outputs') or {}).get('0') or {}).get('script_pubkey_hex', '')
    if not (s.startswith('6a05534c4e4b1422') and s[18:82] == C.content_addr(env).hex()):
        raise Refuse(CFI, '0x14 commitment mismatch at %s' % txid[:8])
    if not sig_ok(env):
        raise Refuse(CFI, 'signature at %s' % txid[:8])
    return t


def validate_tea(t, mandatory_ancestors=True):
    errs = list(TEA_V.iter_errors(t))
    if errs:
        raise Refuse(CFI, 'TEA schema: ' + errs[0].message[:60])
    has_pred = 'predecessor_log_id' in t
    if (t['log_id'] != t['root_log_id']) != has_pred:
        raise Refuse(CFI, 'TEA predecessor_* iff log_id != root_log_id (:155)')
    anc = t.get('ancestor_log_ids')
    if mandatory_ancestors and has_pred and t['predecessor_log_id'] != t['root_log_id'] and anc is None:
        raise Refuse(CFI, 'TEA ancestor_log_ids MANDATORY when predecessor_log_id != root_log_id (:155/:156)')
    if anc is not None:
        if anc[0] != t['root_log_id'] or anc[-1] != t['predecessor_log_id'] or t['log_id'] in anc:
            raise Refuse(CFI, 'TEA ancestor_log_ids endpoint/exclusion (:155/:156)')


def lid_of(pl, ptdr=None):
    return C.log_id_of_payload(pl, ptdr)


# --------------------------------------------------------------------- 0x0b reconstruction (SPEC-05:104-:107, SPEC-02:153)
def name_breaks(chain, issuer):
    """Return (frames, h_seg_final) where frames = [(inclusion_height, h_c, typed_digest_hex, name_input, post_break,
    h_seg_at_frame)] for owner-authored self-update 0x0b frames (SPEC-05:104: new_spk == prev_spk, SIGHASH_ALL)."""
    nm = chain.get('names', {}).get(issuer['name'])
    if not nm:
        return [], None
    ups = sorted(nm.get('updates', []), key=lambda u: u.get('confirmed_height', 0))
    prev_owner, broken, h_seg, out = None, False, None, []
    for u in ups:
        if u.get('op') == 'NAME_FIRSTUPDATE':
            prev_owner, h_seg = u.get('owner_policy'), u.get('confirmed_height')
            continue
        pi = u.get('prev_input') or {}
        authored = bool(pi) and all(b == 1 for b in (pi.get('sighash_bytes') or [0])) and \
            pi.get('witness_policy') == prev_owner
        if u.get('owner_policy') != prev_owner and not authored:
            broken, h_seg = True, u.get('confirmed_height')
        self_upd = authored and u.get('owner_policy') == prev_owner
        tx = chain.get('txs', {}).get(u.get('txid')) or {}
        if self_upd:
            for _k, o in sorted((tx.get('outputs') or {}).items()):
                s = (o or {}).get('script_pubkey_hex', '')
                if s.startswith('6a05534c4e4b0b2a') and len(s) == 100:
                    pl = B(s[16:])
                    out.append((u.get('confirmed_height'), int.from_bytes(pl[33:41], 'little'), pl[1:33].hex(),
                                {'txid': pi.get('txid'), 'vout': pi.get('vout')}, broken, h_seg))
        prev_owner = u.get('owner_policy')
    return out, h_seg


def freeze_hit(chain, issuer, lids, h_cp, log_root_height=None, root_unknown='freeze'):
    """0x0b(log_seal) freeze over the candidate lineage `lids`. Returns (h_c, why) or None.
    log_root_height: root height of the verified lineage (None if unknown); root_unknown: what to do when a post-break
    log_seal frame needs log_root_height but it is unknown ('freeze' = fail closed, 'admit' = treat as pre-h_seg)."""
    frames, _ = name_breaks(chain, issuer)
    for incl_h, h_c, td, ni, post_break, h_seg in frames:
        base = {'type': 'seallink-credential-break/1', 'genesis': chain['genesis'],
                'issuer': {'name': issuer['name'], 'registration': issuer['registration']}, 'role': 'log_seal',
                'name_input': ni, 'h_c': h_c}
        cands = [base] + [dict(base, log_id=l) for l in sorted(lids)]
        if not any(C.H_tag('seallink-credential-break/1', C.jcs(d)).hex() == td for d in cands):
            continue
        if post_break and h_c < h_seg:
            continue                                     # strictly inert (SPEC-02:153, SPEC-05:105)
        if post_break:
            if log_root_height is None:
                if root_unknown == 'admit':
                    continue
            elif log_root_height < h_seg:
                continue                                 # MUST NOT freeze pre-h_seg-rooted logs (SPEC-05:105)
        if h_cp >= h_c:
            return h_c, 'frame@%d h_c=%d post_break=%s h_seg=%s' % (incl_h, h_c, post_break, h_seg)
    return None


def journal_closures(journal):
    """(log_closed_lids, log_seal_closures) from JournalSeed.closures (+ initial_entries closure entries)."""
    logs, seals = set(), []
    j = journal or {}
    items = list((j.get('closures') or {}).items())
    for e in j.get('initial_entries') or []:
        if isinstance(e, dict) and e.get('kind') == 'closure':
            items.append(('entry', e.get('body', {})))
    for _k, v in items:
        if not isinstance(v, dict):
            continue
        s = v.get('subject') or {}
        cause = v.get('cause') or v.get('reason')
        if s.get('subject_kind') == 'log' and cause == LC:
            logs.add(s.get('log_id'))
        if s.get('subject_kind') == 'log_seal':
            seals.append(s)
    return logs, seals


def seal_closure_hit(seals, issuer, lids, h_cp, log_root_height=None, root_unknown='freeze'):
    for s in seals:
        if (s.get('name'), s.get('registration')) != (issuer['name'], issuer['registration']):
            continue
        if 'log_id' in s and s['log_id'] not in lids:
            continue
        mlrh = s.get('min_log_root_height')
        if mlrh is not None:
            if log_root_height is None:
                if root_unknown == 'admit':
                    continue
            elif log_root_height < mlrh:
                continue
        if h_cp >= s['cutoff_height']:
            return s
    return None


# --------------------------------------------------------------------- UTXO spine (SPEC-05:177)
def spine_walk(chain, tx, seq, stop_txid=None, stop_seq=None, gso=None):
    """Walk vout-1 inputs from checkpoint tx at `seq` down to (stop_txid at rem == stop_seq) or genesis outpoint."""
    cur, rem = tx, seq
    while True:
        if stop_txid is not None and rem == stop_seq:
            raise Refuse(CFI, 'reached seq == anchor.seq without encountering anchor.checkpoint_txid (:157)')
        if rem == 1:
            if gso is None or not any(i.get('prev_txid') == gso['txid'] and i.get('prev_vout') == gso['vout']
                                      for i in cur.get('inputs') or []):
                raise Refuse(CFI, 'seq-1 checkpoint does not spend genesis_seal_outpoint')
            return 'genesis'
        ins = [i for i in cur.get('inputs') or [] if i.get('prev_vout') == 1]
        if len(ins) != 1:
            raise Refuse(CFI, 'spine walk break at rem=%d' % rem)
        prev = ins[0]['prev_txid']
        rem -= 1
        if stop_txid is not None and prev == stop_txid:
            if rem != stop_seq:
                raise Refuse(CFI, 'rem %d != anchor.seq %d at anchor (:158)' % (rem, stop_seq))
            return 'anchor'
        nxt = tx_active(chain, prev)
        if nxt is None:
            raise Refuse(CFI, 'spine tx %s not active' % prev[:8])
        s0 = ((nxt.get('outputs') or {}).get('0') or {}).get('script_pubkey_hex', '')
        if not s0.startswith('6a05534c4e4b14'):
            raise Refuse(CFI, 'spine tx %s is not 0x14' % prev[:8])
        cur = nxt


def direct_continuation_check(p, p_txid_prev_outpoint, tea, journal_closes):
    """SPEC-05:158 direct non-terminal continuation p.seq == anchor.seq + 1 spending (anchor.checkpoint_txid, 1)."""
    if (p['seq'] == tea['seq'] + 1 and p_txid_prev_outpoint == {'txid': tea['checkpoint_txid'], 'vout': 1}):
        bad = p.get('prev_checkpoint_id') != tea['checkpoint_state_id']
        if tea['seq'] == 1:
            bad = bad or p.get('checkpoints_root') != C.ckpt_leaf(0, B(tea['checkpoint_state_id'])).hex()
        if bad:
            journal_closes.append(('log', p['log_id']))
            raise Refuse(LC, 'direct continuation prev_checkpoint_id/checkpoints_root != anchor csid (:158)')


def derive(inp, *, mandatory_ancestors=True, strict_stop=True, root_reading='gso_tx', root_unknown='freeze',
           tea_override=None, recheck_after_walk=True):
    """Return (verdict_detail, closes) or raise Refuse. root_reading in {'gso_tx', 'root_cp1'}."""
    chain = inp['chain']
    tea = tea_override if tea_override is not None else inp.get('trusted_epoch_anchor')
    cpe, cptx = inp['checkpoint'], inp['checkpoint_txid']
    pc = inp.get('predecessor_chain') or []
    closes = []
    head = cpe['payload']
    if len(pc) > 64:
        raise Refuse(CFI, 'predecessor_chain maxItems 64 (:162)')
    for k, e in enumerate(pc):
        bad = (not isinstance(e, dict) or not isinstance(e.get('checkpoint'), dict)
               or list(LCP_V.iter_errors(e['checkpoint'])) or not isinstance(e.get('checkpoint_txid'), str))
        if STRICT_PTC and not bad:
            bad = bool(list(PTC_V.iter_errors(e)))
        if bad:
            raise Refuse(CFI, 'predecessor_chain[%d] wire/schema invalid' % k)
    if tea is not None:
        validate_tea(tea, mandatory_ancestors)
        if (head['issuer']['name'], head['issuer']['registration']) != (tea['issuer_name'], tea['issuer_registration']):
            raise Refuse(CFI, 'TEA issuer (name, registration) != checkpoint issuer (:169)')
    lineage = {head['log_id']}
    if head.get('predecessor_log_id'):
        lineage.add(head['predecessor_log_id'])
    if tea is not None:
        lineage |= {tea['log_id'], tea['root_log_id']}
        if 'predecessor_log_id' in tea:
            lineage.add(tea['predecessor_log_id'])
        lineage.update(tea.get('ancestor_log_ids') or [])
    closed, seals = journal_closures(inp.get('journal'))
    if closed & lineage:
        raise Refuse(LC, 'durable LOG_COMPROMISED closure on lineage %s' % sorted(x[:8] for x in closed & lineage))
    hcp = anchored(chain, cpe, cptx)
    h_cp = hcp['confirmed_height']
    # root height (D23-FIX-07b) - only computable when the walk reaches the lineage root itself
    root_height = [None]

    def set_root(root_payload, root_cp_tx):
        g = root_payload['genesis_seal_outpoint']
        gt = tx_active(chain, g['txid'])
        root_height[0] = (gt or {}).get('confirmed_height') if root_reading == 'gso_tx' else root_cp_tx['confirmed_height']

    def freeze_checks(lids, phase):
        # cold walk to genesis: the root height is only learned after the walk -> defer root-dependent decisions
        ru = 'admit' if (phase == 'pre-walk' and tea is None and pc and not root_known[0]) else root_unknown
        fz = freeze_hit(chain, head['issuer'], lids, h_cp, root_height[0] if root_known[0] else None, ru)
        if fz is not None:
            raise Refuse(CIC, '0x0b(log_seal) %s: %s' % (phase, fz[1]))
        sc = seal_closure_hit(seals, head['issuer'], lids, h_cp, root_height[0] if root_known[0] else None, ru)
        if sc is not None:
            raise Refuse(CIC, 'durable log_seal closure %s cutoff=%s mlrh=%s' % (phase, sc['cutoff_height'],
                                                                                 sc.get('min_log_root_height')))

    root_known = [False]
    if tea is None and head['seq'] == 1 and not head.get('predecessor_log_id'):
        set_root(head, hcp)
        root_known[0] = True
    if tea is not None and root_unknown == 'anchor':
        # reading: 'genesis/anchoring root height' of a TEA-anchored lineage := height of the TEA's own genesis seal tx
        gt = tx_active(chain, tea['genesis_seal_outpoint']['txid'])
        root_height[0] = (gt or {}).get('confirmed_height')
        root_known[0] = root_height[0] is not None
    freeze_checks(lineage, 'pre-walk')
    # ------------------------------------------------------------------ same-log anchor (:158)
    if tea is not None and head['log_id'] == tea['log_id']:
        if head['seq'] <= tea['seq']:
            if not (head['seq'] == tea['seq'] and C.checkpoint_state_id(head).hex() == tea['checkpoint_state_id']
                    and cptx == tea['checkpoint_txid'] and head['terminal'] == tea['terminal']):
                raise Refuse(CFI, 'non-exact checkpoint on anchor.log_id with seq <= anchor.seq (:158)')
            return 'exact anchor match', closes
        if tea['terminal']:
            raise Refuse(CFI, 'same-log continuation past a terminal anchor (:158)')
        try:
            direct_continuation_check(head, head.get('prev_log_outpoint'), tea, closes)
        except Refuse:
            raise
        spine_walk(chain, hcp, head['seq'], stop_txid=tea['checkpoint_txid'], stop_seq=tea['seq'])
        return 'same-log anchor reached', closes
    # ------------------------------------------------------------------ head's own spine (seq >= 2) down to its seq 1
    if head['seq'] >= 2:
        spine_walk(chain, hcp, head['seq'], gso=head['genesis_seal_outpoint'])
    # ------------------------------------------------------------------ handover walk
    cur, i, seen, hops = head, 0, tea is None, 0
    while True:
        P = cur.get('predecessor_log_id')
        if P is None:
            break
        entry = pc[i] if i < len(pc) else None
        if tea is not None and P == tea['log_id'] and not seen:
            seen = True
            if entry is not None and entry['checkpoint_txid'] != tea['checkpoint_txid']:
                # non-terminal anchor (:159): anchor(L, seq=a) -> L(seq=s, terminal) -> successor
                ep = entry['checkpoint']['payload']
                if tea['terminal'] or ep['log_id'] != P or not ep['terminal'] or ep['seq'] <= tea['seq']:
                    raise Refuse(CFI, 'predecessor entry on anchor log is not a later terminal checkpoint (:158/:159)')
                t = anchored(chain, entry['checkpoint'], entry['checkpoint_txid'])
                direct_continuation_check(ep, ep.get('prev_log_outpoint'), tea, closes)
                spine_walk(chain, t, ep['seq'], stop_txid=tea['checkpoint_txid'], stop_seq=tea['seq'])
                if cur['genesis_seal_outpoint'] != {'txid': entry['checkpoint_txid'], 'vout': 1}:
                    raise Refuse(CFI, 'handover gso mismatch')
                if cur['seq'] == 1 and cur.get('predecessor_terminal_denials_root') != ep['denials_root']:
                    raise Refuse(CFI, 'ptdr mismatch (:186)')
                tea_ptdr = ep['denials_root']
                i += 1
            else:
                if entry is not None:                        # presented anchor checkpoint must match exactly (:158)
                    ep = entry['checkpoint']['payload']
                    if (ep['log_id'] != tea['log_id'] or ep['seq'] != tea['seq'] or ep['terminal'] != tea['terminal']
                            or C.checkpoint_state_id(ep).hex() != tea['checkpoint_state_id']
                            or ep['denials_root'] != tea['denials_root'] or ep['role'] != head['role']
                            or (ep['issuer']['name'], ep['issuer']['registration']) != (tea['issuer_name'], tea['issuer_registration'])
                            or ep.get('handover_next_policy') != tea.get('handover_next_policy')):
                        raise Refuse(CFI, 'presented anchor checkpoint != TEA (:158)')
                    anchored(chain, entry['checkpoint'], entry['checkpoint_txid'])
                    i += 1
                if not tea['terminal'] or 'handover_next_policy' not in tea:
                    raise Refuse(CFI, 'cold handover from TEA without handover_next_* (:155)')
                if cur['genesis_seal_outpoint'] != {'txid': tea['checkpoint_txid'], 'vout': tea['handover_next_vout']}:
                    raise Refuse(CFI, 'successor gso != anchor handover outpoint (:174)')
                ttx = tx_active(chain, tea['checkpoint_txid']) or {}
                s0 = ((ttx.get('outputs') or {}).get('0') or {}).get('script_pubkey_hex', '')
                if not ttx or not s0.startswith('6a05534c4e4b14'):
                    raise Refuse(CFI, 'anchor.checkpoint_txid is not a confirmed active-chain 0x14 tx (:171/:177)')
                spk = ((ttx.get('outputs') or {}).get('1') or {}).get('script_pubkey_hex')
                if spk != compile_policy(tea['handover_next_policy']):
                    raise Refuse(CFI, 'anchor vout 1 spk != compile(handover_next_policy) (:174)')
                if cur['seq'] == 1 and cur.get('predecessor_terminal_denials_root') != tea['denials_root']:
                    raise Refuse(CFI, 'ptdr != anchor.denials_root (:186)')
                tea_ptdr = tea['denials_root']
            if lid_of(cur, tea_ptdr) != cur['log_id']:
                raise Refuse(CFI, 'log_id recomputation')
            if strict_stop:
                break                                        # STRICT stop-at-TEA (:157)
            # draft.22-style compact-TEA prefix retention (comparison mode only)
            if i >= len(pc):
                break
            cur = pc[i - 1]['checkpoint']['payload'] if i >= 1 else cur
            continue
        if entry is None:
            raise Refuse(CFI, 'missing predecessor entry for %s (must encounter TEA / reach genesis, :157/:162)' % P[:8])
        ep = entry['checkpoint']['payload']
        if ep['log_id'] != P or not ep['terminal'] or 'handover_next_policy' not in ep:
            raise Refuse(CFI, 'predecessor entry mismatch / not handover-terminal')
        t = anchored(chain, entry['checkpoint'], entry['checkpoint_txid'])
        if cur['genesis_seal_outpoint'] != {'txid': entry['checkpoint_txid'], 'vout': 1}:
            raise Refuse(CFI, 'handover gso mismatch')
        if cur['seq'] == 1 and cur.get('predecessor_terminal_denials_root') != ep['denials_root']:
            raise Refuse(CFI, 'ptdr mismatch (:186)')
        if lid_of(cur, ep['denials_root']) != cur['log_id']:
            raise Refuse(CFI, 'log_id recomputation (cur)')
        if ep.get('predecessor_log_id') and lid_of(ep, ep.get('predecessor_terminal_denials_root')) != ep['log_id'] \
                and ep['seq'] == 1:
            raise Refuse(CFI, 'log_id recomputation (entry)')
        if ep['seq'] >= 2:
            spine_walk(chain, t, ep['seq'], gso=ep['genesis_seal_outpoint'])
        lineage.add(ep['log_id'])
        if ep.get('predecessor_log_id'):
            lineage.add(ep['predecessor_log_id'])
        hops += 1
        if hops > 64:
            raise Refuse(CFI, '> 64 cold handover hops (:162)')
        if not ep.get('predecessor_log_id') and tea is None:
            # reached the lineage root
            r_tx = t if ep['seq'] == 1 else None
            if r_tx is not None:
                set_root(ep, r_tx)
                root_known[0] = True
        cur, i = ep, i + 1
    if not seen:
        raise Refuse(CFI, 'TEA never encountered (:157)')
    if i < len(pc):
        raise Refuse(CFI, 'trailing unused predecessor entries (strict stop-at-TEA :157 / :162)')
    if recheck_after_walk:
        if closed & lineage:
            raise Refuse(LC, 'durable closure on walked lineage id')
        freeze_checks(lineage, 'post-walk')
    el = inp.get('expected_log_id')
    if el is not None and el not in lineage:
        raise Refuse(CFI, 'expected_log_id not in authorized lineage (:157/:164)')
    er = inp.get('expect_root_log_id')
    if er is not None and tea is not None and er != tea['root_log_id']:
        return 'ADMIT but expect_root_log_id mismatch', closes
    return 'admit; lineage=%s' % sorted(x[:6] for x in lineage), closes


def run_case(c, **kw):
    try:
        why, closes = derive(c['inputs'], **kw)
        return 'ADMIT', '', why
    except Refuse as r:
        return 'REFUSE', r.code, r.why
    except Exception as e:  # noqa: BLE001
        return 'ERROR', '', repr(e)[:110]


def is_warm(inp):
    j = inp.get('journal') or {}
    return bool(j.get('log_heads')) or any(isinstance(e, dict) and e.get('kind') == 'log-head'
                                           for e in j.get('initial_entries') or [])

#!/usr/bin/env python3
"""F-04/M-17 regression PoC (draft.23): normative SPEC-04 §6 / §6.1 MUSTs with zero discriminating vectors in draft.23 (adapted from the draft.22 slice-F PoC; re-check of draft.22 M-17)
(re-check of draft.21 M-9 "no vector covers it" and M-10/E2-06 0x13 coverage).

Counts, over every origin_status case in security-conformance.json (one parse):
  0x0c recovery targets (non-initial 78-byte frames) whose target FIRSTUPDATE is
    (a) self-funded but carries a wrong or missing link.origin           [SPEC-04:209/210: link.origin == origin_id, else aborted_rec_invalid]
    (b) built with non-minimal pushes                                     [SPEC-04:210 "non-minimal push"]
    (c) positively absent (absent_txids) or mempool-only                  [SPEC-04:210 "positively absent/mempool target_reg"]
    (d) a duplicate of a previously seen binding registration             [SPEC-04:209 "target_reg not previously seen in seen_binding_regs"]
  0x13 frames with
    (e) dual_party_delayed nr.delay_blocks > 144 and frame delay in [144, nr.delay_blocks)  [SPEC-04:243 max(144, nr.delay_blocks)]
    (f) a non-UTF-8 b2_reg name                                           [SPEC-04:245]
CONFIRMED if every one of (a)-(f) has 0 vectors while the corresponding MUST text is present.
"""
import json, os, sys, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fcommon import iter_security_cases, anchor, run
import cl_ledger as C
from slcrypto import object_id


def lineages(ch):
    for n, l in (ch.get('names') or {}).items():
        yield n, l
    for n, regs in (ch.get('name_registrations') or {}).items():
        for l in regs:
            yield n, l


def frames(ch):
    for txid, tx in (ch.get('txs') or {}).items():
        spks = [o.get('script_pubkey_hex', '') for o in (tx.get('outputs') or {}).values()]
        for s in spks:
            if s.startswith('6a05534c4e4b0c') or s.startswith('6a05534c4e4b13'):
                try:
                    yield txid, tx, C.decode_slnk(bytes.fromhex(s))
                except Exception:
                    pass


def bundles(i):
    out = []
    if isinstance(i.get('origin_bundle'), dict):
        out.append(i['origin_bundle'])
    if isinstance(i.get('origin_bundles_by_oid'), dict):
        out += [b for b in i['origin_bundles_by_oid'].values() if isinstance(b, dict)]
    return out


def origin_ids(i):
    s = set()
    for b in bundles(i):
        if isinstance(b.get('origin'), dict) and isinstance(b['origin'].get('payload'), dict):
            s.add(object_id(b['origin']['payload']))
        if isinstance(b.get('name_binding'), dict) and b['name_binding'].get('origin_id'):
            s.add(b['name_binding']['origin_id'])
    return s


def recovery_chain_txids(i, ch):
    """txids reachable by spend edges from every presented origin's recovery_seal (its own 0x0c recovery spine)."""
    spenders = collections.defaultdict(list)
    for txid, tx in (ch.get('txs') or {}).items():
        for inp in tx.get('inputs') or []:
            spenders[inp.get('prev_txid')].append(txid)
    out = set()
    for b in bundles(i):
        o = (b.get('origin') or {}).get('payload') if isinstance(b.get('origin'), dict) else None
        rs = ((o or {}).get('name_recovery') or {}).get('recovery_seal') if isinstance(o, dict) else None
        if not isinstance(rs, dict):
            continue
        frontier = [rs.get('txid')]; depth = 0
        while frontier and depth < 300:
            nxt = []
            for t in frontier:
                for sp in spenders.get(t, []):
                    if sp not in out:
                        out.add(sp); nxt.append(sp)
            frontier = nxt; depth += 1
    return out


def main():
    print('[1] anchors')
    ok = all([
        anchor('spec/SPEC-04-origin-and-guardianship.md', 209, '`target_reg` not previously seen in `seen_binding_regs`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 209, 'and `link.origin == origin_id`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 210, 'wrong `link.origin`, non-minimal push, or positively absent/mempool `target_reg`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 243, '`delay_blocks < min_d` (`max(144, nr.delay_blocks)` under `dual_party_delayed`'),
        anchor('spec/SPEC-04-origin-and-guardianship.md', 245, "`b2_reg`'s target name is not valid UTF-8 (inert)"),
    ])
    cnt = collections.Counter()
    seen_cases = collections.defaultdict(list)
    n_rec = n_13 = 0
    for c in iter_security_cases():
        if c['runner'] != 'origin_status':
            continue
        i = c['inputs']; ch = i.get('chain') or {}
        oids = origin_ids(i)
        init_txids = {b.get('name_binding_txid') for b in bundles(i)}
        nr_by = {}
        for b in bundles(i):
            if isinstance(b.get('origin'), dict) and isinstance(b['origin'].get('payload'), dict):
                nr_by = b['origin']['payload'].get('name_recovery') or {}
                break
        seen = []
        rchain = recovery_chain_txids(i, ch)
        for h, txid, tx, d in sorted(((tx.get('confirmed_height') or 0, txid, tx, d) for txid, tx, d in frames(ch)), key=lambda x: (x[0], x[1])):
            if d['action'] == 12:
                tgt = (d['target_reg_txid'], d['target_reg_vout'])
                if txid in init_txids:
                    seen.append(tgt); continue
                if txid not in rchain:
                    continue   # frame of a nested issuer/guardian origin whose bundle is not presented
                n_rec += 1
                if tgt in seen:
                    cnt['d_duplicate'] += 1; seen_cases['d'].append(c['id'])
                seen.append(tgt)
                if tgt[0] in (ch.get('absent_txids') or []) or ((ch.get('txs') or {}).get(tgt[0]) or {}).get('in_mempool'):
                    cnt['c_absent_or_mempool'] += 1; seen_cases['c'].append(c['id'])
                lin = [l for _, l in lineages(ch) if (l.get('registration') or {}).get('txid') == tgt[0] and (l.get('registration') or {}).get('vout') == tgt[1]]
                if not lin or not lin[0].get('updates'):
                    continue
                fu = lin[0]['updates'][0]
                p = C.parse_cnamescript(bytes.fromhex(fu['output_script_hex']))
                if p and not p['pushes_minimal']:
                    cnt['b_nonminimal'] += 1; seen_cases['b'].append(c['id'])
                try:
                    v = json.loads(p['args'][-1].decode('utf-8')) if p else None
                except Exception:
                    v = None
                lo = ((v or {}).get('link') or {}).get('origin') if isinstance(v, dict) else None
                if fu.get('firstupdate_self_funded') is True and lo not in oids and bundles(i) and all(isinstance(b.get('origin'), dict) for b in bundles(i)):
                    cnt['a_selffunded_wrong_or_missing_origin'] += 1; seen_cases['a'].append(c['id'])
            elif d['action'] == 19:
                n_13 += 1
                nrd = nr_by.get('delay_blocks') if nr_by.get('mode') == 'dual_party_delayed' else None
                if nrd and nrd > 144 and 144 <= d['delay_blocks'] < nrd:
                    cnt['e_delay_between_144_and_nr'] += 1; seen_cases['e'].append(c['id'])
                t = (ch.get('txs') or {}).get(d['b2_reg_txid']) or {}
                for o in (t.get('outputs') or {}).values():
                    q = C.parse_cnamescript(bytes.fromhex(o.get('script_pubkey_hex', '')))
                    if q and q['op'] in ('NAME_FIRSTUPDATE', 'NAME_UPDATE'):
                        try:
                            q['args'][0].decode('utf-8')
                        except UnicodeDecodeError:
                            cnt['f_non_utf8_b2_name'] += 1; seen_cases['f'].append(c['id'])
    keys = ['a_selffunded_wrong_or_missing_origin', 'b_nonminimal', 'c_absent_or_mempool', 'd_duplicate', 'e_delay_between_144_and_nr', 'f_non_utf8_b2_name']
    print('[2] non-initial 0x0c recovery frames scanned: %d; 0x13 frames scanned: %d' % (n_rec, n_13))
    for k in keys:
        print('    %-40s %d %s' % (k, cnt[k], seen_cases[k[0]][:5]))
    # the nested-origin fixtures (d20-a-fix07-*) and branch-origin-missing-envelope are excluded above because their
    # issuer-chain origins are not all presented as bundles.
    zero = [k for k in keys if cnt[k] == 0]
    if ok and len(zero) == len(keys):
        print('RESULT: CONFIRMED 0 vectors for all 6 SPEC-04 §6/§6.1 MUST branches (0x0c target wrong/missing link.origin, non-minimal push, '
              'positively-absent/mempool target, duplicate seen_binding_regs; 0x13 max(144, nr.delay_blocks) lower bound, non-UTF-8 b2_reg name)')
        return 0
    print('RESULT: NOT-CONFIRMED uncovered=%s' % zero)
    return 1


if __name__ == '__main__':
    run(main)

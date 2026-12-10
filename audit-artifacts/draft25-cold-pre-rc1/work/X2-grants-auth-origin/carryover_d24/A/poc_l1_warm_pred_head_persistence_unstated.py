#!/usr/bin/env python3
"""poc_l1_warm_pred_head_persistence_unstated.py  (slice A / fork L1, clean-room)

Claim: the canonical rows of the two NEW draft.24 vectors
  d24-fix05-warm-ho-interior-ancestor-0x0b-freeze-refuse   (NDJSON 3141)
  d24-fix05-warm-ho-interior-ancestor-compromised-refuse   (NDJSON 3142)
depend on an UNSTATED rule: that a cold log_checkpoint verification which authenticates terminal predecessor
checkpoints through `predecessor_chain` ALSO persists those predecessor terminal checkpoints as `log-head`
journal entries. The warm step of each vector has no predecessor_chain and no TrustedEpochAnchor, so per
SPEC-05:186 it must walk journal.log_heads[L1] and [L0] and "fail closed CHAIN_FRAME_INVALID if ANY interior
persisted terminal head is absent". The corpus states only that the verified (presented) head is persisted.
Under that literal reading the warm step refuses CHAIN_FRAME_INVALID, not the pinned CRED_ISSUER_CLOSED /
LOG_COMPROMISED, so the row is not derivable.

Runs from the repo root with the venv python; offline; no tools/ imports.
Prints exactly one final line RESULT: CONFIRMED|NOT-CONFIRMED <reason>; exit 0/1 (2 on error).
"""
import json, os, re, sys, hashlib

def H(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()
def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
def break_digest(genesis, name, reg, ni, h_c, log_id=None):
    o = {'type': 'seallink-credential-break/1', 'genesis': genesis, 'issuer': {'name': name, 'registration': reg},
         'role': 'log_seal', 'name_input': ni, 'h_c': h_c}
    if log_id: o['log_id'] = log_id
    return H('seallink-credential-break/1', jcs(o)).hex()

def main():
    corpus = {}
    for f in ['spec/SPEC-05-contracts-and-credentials.md', 'spec/SPEC-06-grants-and-delegation.md', 'vectors/RUNNERS.md',
              'profiles/PROFILE-artifact-v1.md', 'CONFORMANCE.md']:
        corpus[f] = open(f, encoding='utf-8').read().splitlines()
    # 1) every statement that prescribes WRITING a log-head
    write_stmts = []
    for f, lines in corpus.items():
        for n, line in enumerate(lines, 1):
            for m in re.finditer(r'(log heads are persisted as|Verifiers persist confirmed heads|persist `log-head`)', line):
                write_stmts.append((f, n, line[max(0, m.start() - 40): m.end() + 260]))
    print('[1] statements prescribing log-head persistence:')
    for f, n, s in write_stmts:
        print('   %s:%d: …%s…' % (f, n, s.replace('\n', ' ')))
    mentions_pred = [w for w in write_stmts if re.search(r'predecessor', w[2])]
    # also scan for any sentence that says predecessor (terminal) checkpoints of a predecessor_chain are persisted/appended
    pred_persist = []
    pat_obj = re.compile(r'\b(persist|persists|persisting|append|appends|appending|record|records|recording|write|writes|writing)\b[^.;!|]{0,60}?\b(predecessor|ancestor|hop)', re.I)
    pat_pass = re.compile(r'\b(predecessor|ancestor|hop)\w*\b[^.;!|]{0,60}?\b(is|are|be|being)\s+(persisted|appended|recorded|written)\b', re.I)
    for f, lines in list(corpus.items()) + [('spec/SPEC-02-ledger-and-names.md', open('spec/SPEC-02-ledger-and-names.md', encoding='utf-8').read().splitlines())]:
        for n, line in enumerate(lines, 1):
            for pat in (pat_obj, pat_pass):
                for m in pat.finditer(line):
                    win = line[m.start(): m.end() + 40]  # X2 d25 adapter: object noun may follow 'predecessor' ('... predecessor terminal `log-head`')
                    # a write prescription about log heads must mention a checkpoint / head in its window
                    if re.search(r'checkpoint|log-head|terminal head|log head', win):
                        pred_persist.append((f, n, line[max(0, m.start() - 80): m.end() + 80]))
    print('[1b] sentences that could prescribe persisting predecessor_chain checkpoints:', len(pred_persist))
    for x in pred_persist[:5]: print('   ', x)
    s05 = corpus['spec/SPEC-05-contracts-and-credentials.md']
    # X2 d25 adapter: any SPEC-05 line (draft.25 bolds **mismatched**)
    warm_rule = any('failing closed **`CHAIN_FRAME_INVALID`** if ANY interior persisted terminal head is absent or' in l for l in s05)
    print('[2] SPEC-05:186 warm rule present (walk journal.log_heads, CHAIN_FRAME_INVALID if a persisted terminal head is absent):', warm_rule)
    r180 = next((l for l in corpus['vectors/RUNNERS.md'] if l.startswith('| **`verify_log_checkpoint`')), corpus['vectors/RUNNERS.md'][179])
    _ph = 'persisted terminal handover' if 'persisted terminal handover' in r180 else 'persisted terminal warm handover walk'  # X2 d25 wording
    order_ok = r180.find(_ph) < r180.find('`LOG_COMPROMISED` & `0x0b(log_seal)` closures') and r180.find(_ph) > 0
    print('[2b] RUNNERS:180 orders predecessor/persisted-handover stage BEFORE the closure/0x0b freeze stage:', order_ok)

    d = json.load(open('vectors/security-conformance.json'))
    cases = {c['id']: c for c in d['cases']}
    ok_rows = []
    for cid in ['d24-fix05-warm-ho-interior-ancestor-0x0b-freeze-refuse', 'd24-fix05-warm-ho-interior-ancestor-compromised-refuse']:
        c = cases[cid]; inp = c['inputs']; steps = inp['steps']
        j = inp['journal']
        lc = [s for s in steps if s.get('kind') == 'log_checkpoint']
        s0, sw = lc[0], lc[-1]
        p = sw['checkpoint']['payload']
        L2, L1 = p['log_id'], p.get('predecessor_log_id')
        L0 = s0['predecessor_chain'][-1]['checkpoint']['payload']['log_id']
        seeded_heads = bool(j.get('log_heads')) or any(e.get('kind') == 'log-head' for e in (j.get('initial_entries') or []) if isinstance(e, dict))
        warm_has_pc = bool(sw.get('predecessor_chain')); warm_has_tea = 'trusted_epoch_anchor' in sw
        print('[3] %s: journal seed keys=%s seeded log-heads=%s; step0 cold predecessor_chain=%s; warm step pc=%s tea=%s want=%s/%s' % (
            cid, sorted(j.keys()), seeded_heads, [e['checkpoint']['payload']['log_id'][:8] for e in s0['predecessor_chain']],
            warm_has_pc, warm_has_tea, sw.get('want_verdict'), sw.get('want_refusal')))
        # what the warm step pins under the "predecessors were persisted" reading (W1)
        ch = sw['chain']; name = p['issuer']['name']; reg = p['issuer']['registration']
        frozen = []
        for u in ch['names'][name]['updates']:
            hx = u.get('opreturn_hex')
            if not hx: continue
            b = bytes.fromhex(hx)
            if b[6] != 0x0b: continue
            td = b[9:41].hex(); h_c = int.from_bytes(b[41:49], 'little')
            ni = {'txid': u['prev_input']['txid'], 'vout': u['prev_input']['vout']}
            for lid in (L0, L1, L2):
                if break_digest(p['genesis'], name, reg, ni, h_c, lid) == td:
                    frozen.append((lid[:8], h_c, u['confirmed_height']))
        closures = [s for s in steps if s.get('kind') == 'record_closure']
        h_cp = ch['txs'][sw['checkpoint_txid']]['confirmed_height']
        print('    W1 evidence: log-scoped 0x0b(log_seal) on %s; recorded closures %s; L2 cp h=%d' % (
            frozen, [(s['cause'], s['subject'].get('log_id', '')[:8]) for s in closures], h_cp))
        # W2 (persist only the verified head): journal.log_heads after step 0 = {L2}; L1/L0 absent -> CHAIN_FRAME_INVALID first
        w2 = ('REFUSE', 'CHAIN_FRAME_INVALID')
        want = (sw.get('want_verdict'), sw.get('want_refusal'))
        print('    W2 (only the presented head persisted) -> %s/%s ; vector wants %s/%s' % (w2 + want))
        ok_rows.append(not seeded_heads and not warm_has_pc and not warm_has_tea and want != w2 and L1 and (frozen or closures))
    # 4) pre-draft.24 vector with predecessor_chain + expect_journal_writes is consistent with both readings
    c2506 = cases.get('d19-mc5-cp-hop-already-persisted-no-dup-write-admit')
    if c2506:
        print('[4] d19-mc5-cp-hop-already-persisted-no-dup-write-admit: expect_journal_writes=%s with the predecessor head already seeded (W1 and W2 both give 1 write)'
              % c2506['inputs'].get('expect_journal_writes'))
    confirmed = all(ok_rows) and warm_rule and order_ok and not mentions_pred and not pred_persist
    if confirmed:
        print('RESULT: CONFIRMED - rows 3141/3142 need predecessor terminal heads persisted by a cold predecessor_chain walk; the corpus never states it (literal reading gives CHAIN_FRAME_INVALID)')
        return 0
    print('RESULT: NOT-CONFIRMED - a persistence rule for predecessor heads exists or the warm steps are self-contained')
    return 1

if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: NOT-CONFIRMED - error: %r' % (e,))
        sys.exit(2)

#!/usr/bin/env python3
"""PoC E1-F4: RFC 9162 §2.1.4 edge domain is unspecified/untested in SealLink and RUNNERS §5.1 declares the
wrong refusal code for failing consistency proofs.

Shows that three plausible verifiers -- (A) RFC 9162 §2.1.4.2 verbatim, (B) RFC 6962 / transparency-dev
style (accepts first==second with empty proof, first==0 with empty proof), (C) RFC 9162 but tolerant of
trailing hashes -- produce IDENTICAL results on every consistency proof in the vector corpus
(primitive consistency_3_in_5 + all security-conformance sites), but DIFFERENT results on edge inputs
(first==0, first==second, trailing extra hash), and that the primitive section
artifact_and_log_primitives.rfc9162_consistency_proofs[] which RUNNERS §5.1 reserves for +/- vectors is absent.
Also checks the RUNNERS §5.1 'REFUSE / LOG_COMPROMISED' vs SPEC-05 'non-closing CHAIN_FRAME_INVALID' wording.
Run from repo root.
"""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cleanroom_logs import verify_consistency, consistency_proof, ckpt_leaf, MTH, M

def B(h): return bytes.fromhex(h)

def V_strict(f, s, r1, r2, path):
    return verify_consistency(f, s, r1, r2, path)

def V_6962(f, s, r1, r2, path):          # transparency-dev/merkle VerifyConsistency semantics
    if s < f: return False
    if f == s: return len(path) == 0 and r1 == r2
    if f == 0: return len(path) == 0
    return verify_consistency(f, s, r1, r2, path)

def V_trailing(f, s, r1, r2, path):      # RFC 9162 loop that 'break's at sn == 0 instead of failing
    if not (0 < f < s) or not path: return False
    path = list(path)
    if f & (f - 1) == 0: path = [r1] + path
    fn, sn = f - 1, s - 1
    while fn & 1: fn >>= 1; sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0: break
        if (fn & 1) or fn == sn:
            fr = M(c, fr); sr = M(c, sr)
            if not (fn & 1):
                while True:
                    fn >>= 1; sn >>= 1
                    if (fn & 1) or fn == 0: break
        else:
            sr = M(sr, c)
        fn >>= 1; sn >>= 1
    return fr == r1 and sr == r2 and sn == 0

VARIANTS = {'A_rfc9162': V_strict, 'B_rfc6962_tdev': V_6962, 'C_trailing_ok': V_trailing}

def main():
    w = json.load(open('vectors/wire-jcs-and-hashes.json', encoding='utf-8'))['artifact_and_log_primitives']
    s = json.load(open('vectors/security-conformance.json', encoding='utf-8'))
    spec = open('spec/SPEC-05-contracts-and-credentials.md', encoding='utf-8').read().splitlines()
    runners = open('vectors/RUNNERS.md', encoding='utf-8').read().splitlines()

    corpus = []  # (label, first, second, r1, r2, path, expected_bool)
    t = w['rfc9162_checkpoints_tree']; con = t['consistency_3_in_5']
    corpus.append(('wire:consistency_3_in_5', con['first'], con['second'], B(t['mth_3']), B(t['mth_5']), [B(h) for h in con['hashes']], True))
    for c in s['cases']:
        if c['runner'] != 'log_checkpoint': continue
        for k in ('head_consistency_proof', 'reorg_prev_consistency_proof'):
            if k in c['inputs']:
                ph = list(c['inputs']['journal']['log_heads'].values())[0]; cp = c['inputs']['checkpoint']['payload']; p = c['inputs'][k]
                bound = (p['first'] == ph['max_seq'] - 1 and p['second'] == cp['seq'] - 1)
                corpus.append(('sec:' + c['id'], p['first'], p['second'], B(ph['checkpoints_root']), B(cp['checkpoints_root']),
                               [B(h) for h in p['hashes']], c['expected_verdict'] == 'ADMIT' if bound else False))
    agree = True
    for lab, f, sc, r1, r2, path, exp in corpus:
        res = {n: v(f, sc, r1, r2, path) for n, v in VARIANTS.items()}
        agree &= len(set(res.values())) == 1 and res['A_rfc9162'] == exp
        print('  corpus %-70s %s' % (lab[:70], res))
    print('all variants agree with expected outcome on %d corpus proofs: %s' % (len(corpus), agree))

    csids = [B(x) for x in t['checkpoint_state_ids']]
    C = [ckpt_leaf(i, c) for i, c in enumerate(csids)]
    good = consistency_proof(3, C[:5])
    edges = [
        ('first==second==3, empty proof, equal roots', 3, 3, MTH(C[:3]), MTH(C[:3]), []),
        ('first==0, second==5, empty proof', 0, 5, MTH([]), MTH(C[:5]), []),
        ('first>second (5,3), empty proof', 5, 3, MTH(C[:5]), MTH(C[:3]), []),
        ('valid 3->5 proof + 1 trailing hash', 3, 5, MTH(C[:3]), MTH(C[:5]), good + [C[0]]),
        ('valid 3->5 proof truncated by 1', 3, 5, MTH(C[:3]), MTH(C[:5]), good[:-1]),
    ]
    diverge = 0
    for lab, f, sc, r1, r2, path in edges:
        res = {n: v(f, sc, r1, r2, path) for n, v in VARIANTS.items()}
        d = len(set(res.values())) > 1
        diverge += d
        print('  edge   %-45s %s%s' % (lab, res, '  <-- DIVERGES' if d else ''))

    prim_absent = not w.get('rfc9162_consistency_proofs')
    print('artifact_and_log_primitives.rfc9162_consistency_proofs present:', not prim_absent)
    r_line = [(i + 1, l) for i, l in enumerate(runners) if 'rfc9162_consistency_proofs' in l]
    s_hits = [(i + 1) for i, l in enumerate(spec) if 'consistency' in l and 'non-closing' in l and 'CHAIN_FRAME_INVALID' in l]
    for ln, l in r_line:
        print('  RUNNERS.md:%d: %s' % (ln, l.strip()))
    print('  SPEC-05 lines stating failing consistency proof -> non-closing CHAIN_FRAME_INVALID:', s_hits)
    contradiction = any('LOG_COMPROMISED' in l for _, l in r_line) and bool(s_hits)
    edge_text = [i + 1 for i, l in enumerate(spec) if re.search(r'first\s*(==|<|<=)\s*second|first\s*==\s*0|trailing hash|extra hash', l)]
    print('  SPEC-05 lines stating the first==0 / first==second / trailing-hash rule:', edge_text or 'none')

    if agree and diverge >= 3 and prim_absent and contradiction:
        print('RESULT: CONFIRMED')
        print('reason: %d/%d edge inputs split RFC9162/RFC6962/trailing-tolerant verifiers that all pass every corpus vector; rfc9162_consistency_proofs[] absent; RUNNERS says LOG_COMPROMISED, SPEC-05 says non-closing CHAIN_FRAME_INVALID' % (diverge, len(edges)))
        sys.exit(0)
    print('RESULT: NOT-CONFIRMED')
    print('reason: agree=%s diverge=%d prim_absent=%s contradiction=%s' % (agree, diverge, prim_absent, contradiction))
    sys.exit(1)

if __name__ == '__main__':
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        print('RESULT: ERROR', repr(e)); sys.exit(2)

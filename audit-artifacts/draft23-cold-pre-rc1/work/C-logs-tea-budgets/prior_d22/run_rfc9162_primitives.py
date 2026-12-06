#!/usr/bin/env python3
"""Slice C: run the clean-room RFC 9162 / log primitives against vectors/wire-jcs-and-hashes.json.

- rfc9162_consistency_proofs[] (15 rows) under three verifier readings:
    SPEC+RFC   : SPEC-05:195 rules (i)-(iv) + RFC 9162 §2.1.4.2 verbatim for (v)
    LITERAL-v  : rules (i)-(iv) + rule (v) exactly as paraphrased in SPEC-05:195
    RFC6962    : transparency-dev style (m==0 trivially consistent with empty proof)
- artifact_and_log_primitives: log_entry_digests, log_id_golden, log_id_with_predecessor,
  rfc9162_checkpoints_tree (12 sub-checks), smt256_fixed_depth, smt256_multi_leaf.
Run from repo root with the venv python. Prints a table and a summary line.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cl22 as C  # noqa: E402


def main():
    w = C.load_json('vectors/wire-jcs-and-hashes.json')
    cps = w['rfc9162_consistency_proofs']
    print('rfc9162_consistency_proofs: %d items' % len(cps))
    agree = {'SPEC+RFC': 0, 'LITERAL-v': 0, 'RFC6962': 0}
    print('%-40s %-6s %-9s %-9s %-9s' % ('id', 'exp', 'SPEC+RFC', 'LITERAL-v', 'RFC6962'))
    for it in cps:
        a = (it['first'], it['second'], bytes.fromhex(it['first_root']), bytes.fromhex(it['second_root']),
             [bytes.fromhex(h) for h in it['hashes']])
        exp = bool(it['expected_valid'])
        r1 = C.verify_consistency_spec(*a, init_mode='rfc')
        r2 = C.verify_consistency_spec(*a, init_mode='literal')
        r3 = C.verify_consistency_rfc6962_style(*a)
        for k, r in (('SPEC+RFC', r1), ('LITERAL-v', r2), ('RFC6962', r3)):
            agree[k] += (r == exp)
        mark = lambda r: ('ok ' if r == exp else 'XX ') + ('T' if r else 'F')
        print('%-40s %-6s %-9s %-9s %-9s' % (it['id'], exp, mark(r1), mark(r2), mark(r3)))
        if not exp:
            assert it.get('expected_refusal') == 'CHAIN_FRAME_INVALID', it['id']
    for k, v in agree.items():
        print('AGREE %-10s %d/%d' % (k, v, len(cps)))

    # discriminating coverage: which inputs separate SPEC+RFC from the rival readings
    a = w['artifact_and_log_primitives']['rfc9162_checkpoints_tree']
    csids = [bytes.fromhex(x) for x in a['checkpoint_state_ids']]
    Cl = [C.ckpt_leaf(i, c) for i, c in enumerate(csids)]
    print('empty root == ckpt-empty tag:', C.hx(C.CKPT_EMPTY) == a['empty_root'])
    print('086fef.. == C_0 (one-leaf root)?', C.hx(Cl[0]).startswith('086fef'), C.hx(Cl[0])[:12])
    # honest m == 0 (empty tree) with empty proof: SPEC (i) says invalid, RFC6962 says valid -> no vector has it
    honest_m0 = (0, 2, C.CKPT_EMPTY, C.MTH(Cl[:2]), [])
    print('honest m==0 (first_root=EMPTY, n=2, []): SPEC=%s RFC6962=%s  (no vector carries this input)' % (
        C.verify_consistency_spec(*honest_m0), C.verify_consistency_rfc6962_style(*honest_m0)))

    # --- artifact_and_log_primitives rows -------------------------------------------------------
    ap = w['artifact_and_log_primitives']
    rows = []
    led = ap['log_entry_digests']
    ca = bytes.fromhex(led['input_content_addr'])
    for key in sorted(led):
        if key == 'input_content_addr':
            continue
        kb = int(key.split('_0x')[1], 16)
        rows.append(('log_entry_digests#' + key, C.hx(C.log_entry_digest(kb, ca)) == led[key]))
    for sec in ('log_id_golden', 'log_id_with_predecessor'):
        g = ap[sec]
        got = C.compute_log_id(g['network'], g['genesis'], g['role'], g['issuer_name'], g['issuer_registration'],
                               g['genesis_seal_outpoint'], g.get('predecessor_log_id'),
                               g.get('predecessor_terminal_denials_root'))
        rows.append((sec + '#0', got == g['log_id']))
    t = ap['rfc9162_checkpoints_tree']
    chk = [C.hx(C.CKPT_EMPTY) == t['empty_root']]
    for n in (3, 4, 5):
        chk.append(C.hx(C.MTH(Cl[:n])) == t['mth_%d' % n])
    chk.append([C.hx(p) for p in C.peaks_of(Cl[:3])] == t['peaks_3'])
    chk.append(C.hx(C.fold_right(C.peaks_of(Cl[:3]))) == t['mth_3'])
    r4, p4 = C.append_rfc9162_leaf(C.peaks_of(Cl[:3]), 3, Cl[3])
    chk.append(C.hx(r4) == t['mth_4'])
    r5, _ = C.append_rfc9162_leaf(p4, 4, Cl[4])
    chk.append(C.hx(r5) == t['mth_5'])
    inc = t['inclusion_idx2_in_5']
    chk.append(C.verify_inclusion(2, 5, Cl[2], [bytes.fromhex(h) for h in inc['hashes']], bytes.fromhex(t['mth_5'])))
    chk.append([C.hx(h) for h in C.inclusion_path(2, Cl[:5])] == inc['hashes'])
    con = t['consistency_3_in_5']
    chk.append(C.verify_consistency_spec(3, 5, bytes.fromhex(t['mth_3']), bytes.fromhex(t['mth_5']),
                                         [bytes.fromhex(h) for h in con['hashes']]))
    chk.append([C.hx(h) for h in C.consistency_proof(3, Cl[:5])] == con['hashes'])
    rows.append(('rfc9162_checkpoints_tree#0 (%d/%d sub-checks)' % (sum(chk), len(chk)), all(chk)))
    s = ap['smt256_fixed_depth']
    chk = [C.hx(C.SMT_D[0]) == s['D0'], C.hx(C.SMT_D[1]) == s['D1'], C.hx(C.SMT_D[256]) == s['D256_empty_root'],
           C.smt_verify(s['absence_proof']), C.smt_verify(s['inclusion_proof'])]
    rows.append(('smt256_fixed_depth#0 (%d/%d)' % (sum(chk), len(chk)), all(chk)))
    s = ap['smt256_multi_leaf']
    chk = [C.smt_verify(p) and p['root'] == s['root'] for p in s['proofs']]
    rows.append(('smt256_multi_leaf#0 (%d/%d proofs)' % (sum(chk), len(chk)), all(chk)))
    for rid, ok in rows:
        print('%-55s %s' % (rid, 'PASS' if ok else 'FAIL'))
    # self-consistency: generated proofs verify for all 0<m<n<=40 under SPEC+RFC; LITERAL-v count
    leaves = [C.ckpt_leaf(i, C.sha256(b'cs%d' % i)) for i in range(40)]
    tot = lit_ok = 0
    for n in range(2, 41):
        for m in range(1, n):
            pf = C.consistency_proof(m, leaves[:n])
            assert C.verify_consistency_spec(m, n, C.MTH(leaves[:m]), C.MTH(leaves[:n]), pf), (m, n)
            tot += 1
            lit_ok += C.verify_consistency_spec(m, n, C.MTH(leaves[:m]), C.MTH(leaves[:n]), pf, init_mode='literal')
    print('self-test: %d/%d honest proofs (0<m<n<=40) verify under SPEC+RFC; %d/%d under LITERAL-v' % (tot, tot, lit_ok, tot))
    ok_all = agree['SPEC+RFC'] == len(cps) and all(ok for _, ok in rows)
    print('SUMMARY: SPEC+RFC %d/%d consistency rows; LITERAL-v %d/%d; RFC6962 %d/%d; primitives %d/%d PASS' % (
        agree['SPEC+RFC'], len(cps), agree['LITERAL-v'], len(cps), agree['RFC6962'], len(cps),
        sum(ok for _, ok in rows), len(rows)))
    return 0 if ok_all else 1


if __name__ == '__main__':
    sys.exit(main())

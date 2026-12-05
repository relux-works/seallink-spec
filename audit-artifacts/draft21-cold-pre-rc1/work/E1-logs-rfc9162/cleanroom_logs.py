#!/usr/bin/env python3
"""Clean-room SealLink v1.0.0-draft.21 0x14 log primitives (slice E1).

Written ONLY from the normative reader corpus (no tools/*.py):
  - SPEC-01 SL-WIRE-006 (Restricted RFC 8785 JCS), SL-WIRE-011 (H_tag, object_id, content_addr)
  - SPEC-02 §5.3 (Merkle batch: sorted digests, tagged leaf/node, odd promotion)
  - SPEC-05 §6 item 1 (log_id), item 2 (batch_root, checkpoint_state_id, C_i, M, MTH,
    peaks/fold_right/append_rfc9162_leaf), item 3 (Fixed-Depth-256 SMT)
  - RFC 9162 §2.1.1 (MTH), §2.1.3 (inclusion), §2.1.4 (consistency)
  - vectors/RUNNERS.md §5.1 (row ids for artifact_and_log_primitives)

Run from the repo root:
    python3 audit-artifacts/draft21-cold-pre-rc1/work/E1-logs-rfc9162/cleanroom_logs.py
Prints one line per vector row: <row-id> <PASS|FAIL|ABSENT> <detail>, then a summary.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys

# ---------------------------------------------------------------------------
# SPEC-01: Restricted JCS + three hashes
# ---------------------------------------------------------------------------

def _jcs_str(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif ch == '\n':
            out.append('\\n')  # only legal at x-seallink-allow-lf paths; never hit in log objects
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def jcs(v) -> bytes:
    """Restricted RFC 8785 JCS (SL-WIRE-006): sorted keys by UTF-16 code units, no whitespace,
    integers only, booleans, no null."""
    def enc(x) -> str:
        if isinstance(x, bool):
            return 'true' if x else 'false'
        if isinstance(x, int):
            if x < 0 or x > 9007199254740991:
                raise ValueError('WIRE_NUMBER')
            return str(x)
        if isinstance(x, str):
            return _jcs_str(x)
        if isinstance(x, list):
            return '[' + ','.join(enc(i) for i in x) + ']'
        if isinstance(x, dict):
            keys = sorted(x.keys(), key=lambda k: k.encode('utf-16-be'))
            return '{' + ','.join(_jcs_str(k) + ':' + enc(x[k]) for k in keys) + '}'
        if x is None:
            raise ValueError('WIRE_VALUE')
        raise ValueError('WIRE_VALUE: %r' % (type(x),))
    return enc(v).encode('utf-8')


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def H_tag(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode('ascii'))
    return sha256(t + t + msg)


def object_id(payload: dict) -> bytes:
    return sha256(jcs(payload))


def content_addr(envelope: dict) -> bytes:
    return sha256(jcs(envelope))

# ---------------------------------------------------------------------------
# SPEC-05 §6 item 1: log_id
# ---------------------------------------------------------------------------

def compute_log_id(network, genesis, role, issuer_name, issuer_registration, genesis_seal_outpoint,
                   predecessor_log_id=None, predecessor_terminal_denials_root=None) -> bytes:
    obj = {
        'genesis': genesis,
        'genesis_seal_outpoint': {'txid': genesis_seal_outpoint['txid'], 'vout': genesis_seal_outpoint['vout']},
        'issuer_name': issuer_name,
        'issuer_registration': {'txid': issuer_registration['txid'], 'vout': issuer_registration['vout']},
        'network': network,
        'role': role,
    }
    if (predecessor_log_id is None) != (predecessor_terminal_denials_root is None):
        raise ValueError('predecessor_* MUST be included together')
    if predecessor_log_id is not None:
        obj['predecessor_log_id'] = predecessor_log_id
        obj['predecessor_terminal_denials_root'] = predecessor_terminal_denials_root
    return H_tag('seallink-log-id/1', jcs(obj))

# ---------------------------------------------------------------------------
# SPEC-05 §6 item 2: batch_root, log entry digests, checkpoint_state_id
# ---------------------------------------------------------------------------

LOG_ENTRY_KINDS = {'issue': 0x01, 'revocation': 0x02, 'reinstatement': 0x03}


def log_entry_digest(kind_byte: int, content_addr_32: bytes) -> bytes:
    assert len(content_addr_32) == 32 and kind_byte in (1, 2, 3)
    return H_tag('seallink-log-entry/1', bytes([kind_byte]) + content_addr_32)


def merkle_batch_root(item_digests) -> bytes:
    """SPEC-02 §5.3: dedupe+sort, tagged leaf, tagged node, odd promotion; N==1 -> L_0."""
    ds = sorted(set(bytes(d) for d in item_digests))
    if not ds:
        raise ValueError('empty batch')
    level = [H_tag('seallink-merkle-leaf/1', d) for d in ds]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(H_tag('seallink-merkle-node/1', level[i] + level[i + 1]))
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def log_batch_root(entry_digests) -> bytes:
    """SPEC-05 §6 item 2: batch_root over d_i via SPEC-02 §5.3, or H_tag(batch-empty) if batch_count == 0."""
    if not entry_digests:
        return H_tag('seallink-batch-empty/1', b'')
    return merkle_batch_root(entry_digests)


def checkpoint_state_id(payload: dict) -> bytes:
    p = {k: v for k, v in payload.items() if k != 'prev_log_outpoint'}
    return sha256(jcs(p))

# ---------------------------------------------------------------------------
# SPEC-05 §6 item 2 + RFC 9162 §2.1: checkpoints tree
# ---------------------------------------------------------------------------

CKPT_EMPTY = H_tag('seallink-log-ckpt-empty/1', b'')


def ckpt_leaf(i: int, csid32: bytes) -> bytes:
    """C_i = H_tag('seallink-log-ckpt-leaf/1', uint64_be(i + 1) || checkpoint_state_id(cp_{i+1}))."""
    assert len(csid32) == 32
    return H_tag('seallink-log-ckpt-leaf/1', (i + 1).to_bytes(8, 'big') + csid32)


def M(L: bytes, R: bytes) -> bytes:
    return H_tag('seallink-log-ckpt-node/1', L + R)


def _k(n: int) -> int:
    """Largest power of two strictly smaller than n (n > 1)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def MTH(leaves) -> bytes:
    """RFC 9162 §2.1.1 over already-tagged leaf hashes C_i (empty -> seallink-log-ckpt-empty/1)."""
    n = len(leaves)
    if n == 0:
        return CKPT_EMPTY
    if n == 1:
        return leaves[0]
    k = _k(n)
    return M(MTH(leaves[:k]), MTH(leaves[k:]))


def peaks_of(leaves):
    """Binary peaks left-to-right from largest subtree to smallest; len == popcount(N)."""
    out, start, n = [], 0, len(leaves)
    bit = 1 << max(n.bit_length() - 1, 0)
    while bit:
        if n & bit:
            out.append(MTH(leaves[start:start + bit]))
            start += bit
        bit >>= 1
    return out


def fold_right(peaks) -> bytes:
    if not peaks:
        return CKPT_EMPTY
    acc = peaks[-1]
    for p in reversed(peaks[:-1]):
        acc = M(p, acc)
    return acc


def append_rfc9162_leaf(peaks, N: int, C_N: bytes):
    """Spec pseudo-code: c = C_N; t = N; while t & 1: c = M(peaks.pop(), c); t >>= 1;
    peaks.append(c); return fold_right(M, peaks).  Returns (new_root, new_peaks)."""
    peaks = list(peaks)
    c, t = C_N, N
    while t & 1:
        c = M(peaks.pop(), c)
        t >>= 1
    peaks.append(c)
    return fold_right(peaks), peaks

# --- RFC 9162 §2.1.3 inclusion ---------------------------------------------

def inclusion_path(m: int, leaves):
    n = len(leaves)
    if n <= 1:
        return []
    k = _k(n)
    if m < k:
        return inclusion_path(m, leaves[:k]) + [MTH(leaves[k:])]
    return inclusion_path(m - k, leaves[k:]) + [MTH(leaves[:k])]


def verify_inclusion(leaf_index: int, tree_size: int, leaf_hash: bytes, path, root: bytes) -> bool:
    """RFC 9162 §2.1.3.2 verbatim (with SealLink node hash M)."""
    if leaf_index >= tree_size:
        return False
    fn, sn, r = leaf_index, tree_size - 1, leaf_hash
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = M(p, r)
            if not (fn & 1):
                while True:
                    fn >>= 1
                    sn >>= 1
                    if (fn & 1) or fn == 0:
                        break
        else:
            r = M(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root

# --- RFC 9162 §2.1.4 consistency -------------------------------------------

def _subproof(m: int, leaves, b: bool):
    n = len(leaves)
    if m == n:
        return [] if b else [MTH(leaves)]
    k = _k(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [MTH(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [MTH(leaves[:k])]


def consistency_proof(m: int, leaves):
    """RFC 9162 §2.1.4.1 PROOF(m, D_n), defined for 0 < m < n."""
    n = len(leaves)
    assert 0 < m < n
    return _subproof(m, leaves, True)


def verify_consistency(first: int, second: int, first_hash: bytes, second_hash: bytes, path) -> bool:
    """RFC 9162 §2.1.4.2 verbatim (precondition 0 < first < second), SealLink node hash M.
    Returns False for any input outside the RFC's stated domain."""
    if not (0 < first < second):
        return False
    path = list(path)
    if len(path) == 0:  # step 1
        return False
    if first & (first - 1) == 0:  # step 2: exact power of 2
        path = [first_hash] + path
    fn, sn = first - 1, second - 1  # step 3
    while fn & 1:  # step 4
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]  # step 5
    for c in path[1:]:  # step 6
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = M(c, fr)
            sr = M(c, sr)
            if not (fn & 1):
                while True:
                    fn >>= 1
                    sn >>= 1
                    if (fn & 1) or fn == 0:
                        break
        else:
            sr = M(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_hash and sr == second_hash and sn == 0  # step 7


def verify_consistency_rfc6962_style(first, second, first_hash, second_hash, path) -> bool:
    """Variant some implementations use: accepts first == second iff path empty and roots equal,
    and first == 0 iff path empty. Used only to demonstrate the m==n / m==0 ambiguity."""
    if first > second:
        return False
    if first == second:
        return len(path) == 0 and first_hash == second_hash
    if first == 0:
        return len(path) == 0
    return verify_consistency(first, second, first_hash, second_hash, path)

# ---------------------------------------------------------------------------
# SPEC-05 §6 item 3: Fixed-Depth-256 logical binary SMT
# ---------------------------------------------------------------------------

SMT_D = [H_tag('seallink-smt-empty/1', b'')]
for _h in range(1, 257):
    SMT_D.append(H_tag('seallink-smt-node/1', SMT_D[_h - 1] + SMT_D[_h - 1]))


def smt_key(denial_key: str) -> bytes:
    return sha256(denial_key.encode('utf-8'))


def smt_leaf(k32: bytes, v32: bytes) -> bytes:
    return H_tag('seallink-smt-leaf/1', k32 + v32)


def smt_node(L: bytes, R: bytes) -> bytes:
    return H_tag('seallink-smt-node/1', L + R)


def _bit(b32: bytes, d: int) -> int:
    return (b32[d >> 3] >> (7 - (d & 7))) & 1


def _smt_sub(items, depth: int) -> bytes:
    """Root of the subtree at `depth` (height 256 - depth) holding items [(k, leafhash)]."""
    if not items:
        return SMT_D[256 - depth]
    if depth == 256:
        assert len(items) == 1
        return items[0][1]
    left = [it for it in items if _bit(it[0], depth) == 0]
    right = [it for it in items if _bit(it[0], depth) == 1]
    return smt_node(_smt_sub(left, depth + 1), _smt_sub(right, depth + 1))


def smt_root(kv: dict) -> bytes:
    items = [(smt_key(k), smt_leaf(smt_key(k), bytes.fromhex(v))) for k, v in kv.items()]
    return _smt_sub(items, 0)


def smt_prove(kv: dict, key_str: str):
    k = smt_key(key_str)
    items = [(smt_key(a), smt_leaf(smt_key(a), bytes.fromhex(v))) for a, v in kv.items()]
    sibs_by_depth = {}
    cur = items
    for d in range(256):
        same = [it for it in cur if _bit(it[0], d) == _bit(k, d)]
        other = [it for it in cur if _bit(it[0], d) != _bit(k, d)]
        sib = _smt_sub(other, d + 1)
        if sib != SMT_D[255 - d]:
            sibs_by_depth[d] = sib
        cur = same
    bitmap = bytearray(32)
    for d in sibs_by_depth:
        bitmap[d >> 3] |= 1 << (7 - (d & 7))
    siblings = [sibs_by_depth[d].hex() for d in range(255, -1, -1) if d in sibs_by_depth]
    included = key_str in kv
    proof = {'root': _smt_sub(items, 0).hex(), 'key_str': key_str,
             'state': 'included' if included else 'absent', 'bitmap_hex': bytes(bitmap).hex(),
             'siblings': siblings}
    if included:
        proof['value'] = kv[key_str]
    return proof


def smt_verify(proof: dict) -> bool:
    """SPEC-05 §6 item 3 SmtProof verification incl. canonical sib != D[h-1] and len == popcount."""
    k = smt_key(proof['key_str'])
    bm = bytes.fromhex(proof['bitmap_hex'])
    sibs = [bytes.fromhex(s) for s in proof['siblings']]
    if len(sibs) != sum(bin(x).count('1') for x in bm):
        return False
    if proof['state'] == 'included':
        if 'value' not in proof:
            return False
        cur = smt_leaf(k, bytes.fromhex(proof['value']))
    elif proof['state'] == 'absent':
        if 'value' in proof:
            return False
        cur = SMT_D[0]
    else:
        return False
    it = iter(sibs)
    for d in range(255, -1, -1):
        h = 256 - d
        if _bit(bm, d):
            sib = next(it)
            if sib == SMT_D[h - 1]:
                return False
        else:
            sib = SMT_D[h - 1]
        cur = smt_node(cur, sib) if _bit(k, d) == 0 else smt_node(sib, cur)
    return cur == bytes.fromhex(proof['root'])

# ---------------------------------------------------------------------------
# Vector runner: vectors/wire-jcs-and-hashes.json -> artifact_and_log_primitives
# ---------------------------------------------------------------------------

def _hx(b: bytes) -> str:
    return b.hex()


def run_rows(vec_path='vectors/wire-jcs-and-hashes.json', out=sys.stdout):
    d = json.load(open(vec_path, encoding='utf-8'))
    a = d['artifact_and_log_primitives']
    rows = []

    def row(rid, ok, detail):
        rows.append((rid, ok, detail))
        print('%-62s %s  %s' % (rid, 'PASS' if ok is True else ('ABSENT' if ok is None else 'FAIL'), detail), file=out)

    # --- log_entry_digests (#<sorted_key>) -------------------------------
    led = a['log_entry_digests']
    ca = bytes.fromhex(led['input_content_addr'])
    for key in sorted(led):
        if key == 'input_content_addr':
            # RUNNERS §5.1 says '#<sorted_key>' but this key is the INPUT, not a digest vector.
            print('%-62s %s  %s' % ('artifact_and_log_primitives.log_entry_digests#' + key, 'SKIP',
                                     'input member (not a vector); canonical NDJSON emits no row'), file=out)
            continue
        kb = int(key.split('_0x')[1], 16)
        got = _hx(log_entry_digest(kb, ca))
        row('artifact_and_log_primitives.log_entry_digests#' + key, got == led[key], 'got=%s' % got[:16])

    # --- log_id_golden / log_id_with_predecessor -------------------------
    for sec in ('log_id_golden', 'log_id_with_predecessor'):
        g = a[sec]
        got = _hx(compute_log_id(g['network'], g['genesis'], g['role'], g['issuer_name'],
                                 g['issuer_registration'], g['genesis_seal_outpoint'],
                                 g.get('predecessor_log_id'), g.get('predecessor_terminal_denials_root')))
        row('artifact_and_log_primitives.%s#0' % sec, got == g['log_id'], 'got=%s' % got[:16])

    # --- rfc9162_checkpoints_tree ----------------------------------------
    t = a['rfc9162_checkpoints_tree']
    csids = [bytes.fromhex(x) for x in t['checkpoint_state_ids']]
    C = [ckpt_leaf(i, c) for i, c in enumerate(csids)]
    checks = {}
    checks['empty_root'] = _hx(CKPT_EMPTY) == t['empty_root']
    for n in (3, 4, 5):
        checks['mth_%d' % n] = _hx(MTH(C[:n])) == t['mth_%d' % n]
    checks['peaks_3'] = [_hx(p) for p in peaks_of(C[:3])] == t['peaks_3']
    checks['fold(peaks_3)==mth_3'] = _hx(fold_right(peaks_of(C[:3]))) == t['mth_3']
    r4, p4 = append_rfc9162_leaf(peaks_of(C[:3]), 3, C[3])
    checks['append(peaks_3,3,C_3)==mth_4'] = _hx(r4) == t['mth_4']
    r5, _ = append_rfc9162_leaf(p4, 4, C[4])
    checks['append(peaks_4,4,C_4)==mth_5'] = _hx(r5) == t['mth_5']
    inc = t['inclusion_idx2_in_5']
    checks['inclusion_idx2_in_5 verifies'] = verify_inclusion(
        inc['leaf_index'], inc['tree_size'], C[inc['leaf_index']], [bytes.fromhex(h) for h in inc['hashes']],
        bytes.fromhex(t['mth_%d' % inc['tree_size']]))
    checks['inclusion_idx2_in_5 == generated'] = [_hx(h) for h in inclusion_path(2, C[:5])] == inc['hashes']
    con = t['consistency_3_in_5']
    checks['consistency_3_in_5 verifies'] = verify_consistency(
        con['first'], con['second'], bytes.fromhex(t['mth_%d' % con['first']]),
        bytes.fromhex(t['mth_%d' % con['second']]), [bytes.fromhex(h) for h in con['hashes']])
    checks['consistency_3_in_5 == generated'] = [_hx(h) for h in consistency_proof(3, C[:5])] == con['hashes']
    bad = [k for k, v in checks.items() if not v]
    row('artifact_and_log_primitives.rfc9162_checkpoints_tree#0', not bad,
        '%d/%d sub-checks%s' % (len(checks) - len(bad), len(checks), (' FAILED=' + ','.join(bad)) if bad else ''))

    # --- rfc9162_consistency_proofs[] (RUNNERS §5.1: 'when present') -----
    cps = a.get('rfc9162_consistency_proofs')
    if not cps:
        print('%-62s %s  %s' % ('artifact_and_log_primitives.rfc9162_consistency_proofs[]', 'ABSENT',
                                 'section value=%r -> 0 rows (no primitive +/- consistency vectors)' % (cps,)), file=out)
    else:  # pragma: no cover - not present in draft.21
        for it in cps:
            ok = verify_consistency(it['first'], it['second'], bytes.fromhex(it['first_root']),
                                    bytes.fromhex(it['second_root']), [bytes.fromhex(h) for h in it['hashes']])
            row('artifact_and_log_primitives.rfc9162_consistency_proofs#' + it['id'], ok == (it.get('expected', 'PASS') == 'PASS'), '')

    # --- smt256_fixed_depth ----------------------------------------------
    s = a['smt256_fixed_depth']
    checks = {
        'D0': _hx(SMT_D[0]) == s['D0'],
        'D1': _hx(SMT_D[1]) == s['D1'],
        'D256_empty_root': _hx(SMT_D[256]) == s['D256_empty_root'],
        'root(kv)': _hx(smt_root(s['kv'])) == s['root'],
        'absence_proof verifies': smt_verify(s['absence_proof']),
        'inclusion_proof verifies': smt_verify(s['inclusion_proof']),
        'absence_proof == generated': smt_prove(s['kv'], s['absence_proof']['key_str']) == s['absence_proof'],
        'inclusion_proof == generated': smt_prove(s['kv'], s['inclusion_proof']['key_str']) == s['inclusion_proof'],
    }
    bad = [k for k, v in checks.items() if not v]
    row('artifact_and_log_primitives.smt256_fixed_depth#0', not bad,
        '%d/%d sub-checks%s' % (len(checks) - len(bad), len(checks), (' FAILED=' + ','.join(bad)) if bad else ''))

    # --- smt256_multi_leaf ------------------------------------------------
    s = a['smt256_multi_leaf']
    checks = {'root(kv)': _hx(smt_root(s['kv'])) == s['root']}
    for i, p in enumerate(s['proofs']):
        checks['proof[%d] verifies' % i] = smt_verify(p)
        checks['proof[%d] == generated' % i] = smt_prove(s['kv'], p['key_str']) == p
        checks['proof[%d].root == root' % i] = p['root'] == s['root']
    bad = [k for k, v in checks.items() if not v]
    row('artifact_and_log_primitives.smt256_multi_leaf#0', not bad,
        '%d/%d sub-checks%s' % (len(checks) - len(bad), len(checks), (' FAILED=' + ','.join(bad)) if bad else ''))

    npass = sum(1 for r in rows if r[1] is True)
    print('SUMMARY: %d/%d in-scope artifact_and_log_primitives rows PASS (rfc9162_consistency_proofs[] absent -> 0 rows)'
          % (npass, len(rows)), file=out)
    return rows


def _selftest_rfc9162():
    """Exhaustive self-consistency of MTH/peaks/append/inclusion/consistency for n <= 40."""
    leaves = [ckpt_leaf(i, sha256(b'cs%d' % i)) for i in range(40)]
    for n in range(0, 41):
        assert fold_right(peaks_of(leaves[:n])) == MTH(leaves[:n]), n
        assert len(peaks_of(leaves[:n])) == bin(n).count('1')
        if n >= 1:
            r, _ = append_rfc9162_leaf(peaks_of(leaves[:n - 1]), n - 1, leaves[n - 1])
            assert r == MTH(leaves[:n]), n
        for m in range(n):
            assert verify_inclusion(m, n, leaves[m], inclusion_path(m, leaves[:n]), MTH(leaves[:n])), (m, n)
        for m in range(1, n):
            pr = consistency_proof(m, leaves[:n])
            assert verify_consistency(m, n, MTH(leaves[:m]), MTH(leaves[:n]), pr), (m, n)
            assert len(pr) <= 2 * (n.bit_length()), (m, n)
    return True


if __name__ == '__main__':
    root = os.getcwd()
    if not os.path.exists(os.path.join(root, 'vectors', 'wire-jcs-and-hashes.json')):
        print('run from repo root', file=sys.stderr)
        sys.exit(2)
    _selftest_rfc9162()
    print('selftest: RFC 9162 MTH/peaks/append/inclusion/consistency round-trip n<=40 OK')
    rows = run_rows()
    sys.exit(0 if all(r[1] is True for r in rows) else 1)

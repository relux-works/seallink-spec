#!/usr/bin/env python3
"""Slice C (draft.23) clean-room 0x14 log primitives (copied from the draft.22 slice C cl22.py; adds the draft.23 literal rule (v)).

Written ONLY from the normative reader corpus (no tools/*.py, no implementation code):
  - SPEC-01 SL-WIRE-006 (Restricted JCS), SL-WIRE-011 (H_tag, object_id, content_addr)
  - SPEC-02 §5.3 (Merkle batch)  - SPEC-05 §6 items 1-3 (log_id, batch_root, checkpoint_state_id,
    C_i, M, MTH, peaks/fold_right/append_rfc9162_leaf, RFC 9162 edge rules (i)-(v), SMT)
  - RFC 9162 §2.1.1 (MTH), §2.1.3.2 (inclusion verify), §2.1.4.1/§2.1.4.2 (consistency gen/verify)
Adapted (structure only) from the draft.21 E1 clean-room audit artifact.
"""
from __future__ import annotations

import hashlib
import json


# ----------------------------------------------------------------------------- SPEC-01
def _jcs_str(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch == '"':
            out.append('\\"')
        elif ch == '\\':
            out.append('\\\\')
        elif ch == '\n':
            out.append('\\n')
        elif ord(ch) < 0x20:
            raise ValueError('WIRE_STRING control char')
        else:
            out.append(ch)
    out.append('"')
    return ''.join(out)


def jcs(v) -> bytes:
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
        raise ValueError('WIRE_VALUE %r' % type(x))
    return enc(v).encode('utf-8')


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def H_tag(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode('ascii'))
    return sha256(t + t + msg)


def object_id(payload) -> bytes:
    return sha256(jcs(payload))


def content_addr(envelope) -> bytes:
    return sha256(jcs(envelope))


# ----------------------------------------------------------------------------- SPEC-05 §6 item 1
def compute_log_id(network, genesis, role, issuer_name, issuer_registration, genesis_seal_outpoint,
                   predecessor_log_id=None, predecessor_terminal_denials_root=None) -> str:
    obj = {'genesis': genesis,
           'genesis_seal_outpoint': {'txid': genesis_seal_outpoint['txid'], 'vout': genesis_seal_outpoint['vout']},
           'issuer_name': issuer_name,
           'issuer_registration': {'txid': issuer_registration['txid'], 'vout': issuer_registration['vout']},
           'network': network, 'role': role}
    if (predecessor_log_id is None) != (predecessor_terminal_denials_root is None):
        raise ValueError('predecessor_* MUST be included together')
    if predecessor_log_id is not None:
        obj['predecessor_log_id'] = predecessor_log_id
        obj['predecessor_terminal_denials_root'] = predecessor_terminal_denials_root
    return H_tag('seallink-log-id/1', jcs(obj)).hex()


def log_id_of_payload(p, ptdr=None) -> str:
    """Recompute log_id from a checkpoint payload. At seq>=2 the predecessor_terminal_denials_root is not in
    the payload and must come from the authenticated predecessor terminal / TEA (ptdr argument)."""
    pred = p.get('predecessor_log_id')
    if pred is not None:
        ptdr = p.get('predecessor_terminal_denials_root', ptdr)
    return compute_log_id(p['network'], p['genesis'], p['role'], p['issuer']['name'], p['issuer']['registration'],
                          p['genesis_seal_outpoint'], pred, ptdr if pred is not None else None)


# ----------------------------------------------------------------------------- SPEC-05 §6 item 2
def log_entry_digest(kind_byte: int, ca32: bytes) -> bytes:
    return H_tag('seallink-log-entry/1', bytes([kind_byte]) + ca32)


def merkle_batch_root(item_digests) -> bytes:
    ds = sorted(set(bytes(d) for d in item_digests))
    level = [H_tag('seallink-merkle-leaf/1', d) for d in ds]
    while len(level) > 1:
        nxt = [H_tag('seallink-merkle-node/1', level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def checkpoint_state_id(payload) -> bytes:
    return sha256(jcs({k: v for k, v in payload.items() if k != 'prev_log_outpoint'}))


CKPT_EMPTY = H_tag('seallink-log-ckpt-empty/1', b'')


def ckpt_leaf(i: int, csid32: bytes) -> bytes:
    return H_tag('seallink-log-ckpt-leaf/1', (i + 1).to_bytes(8, 'big') + csid32)


def M(L: bytes, R: bytes) -> bytes:
    return H_tag('seallink-log-ckpt-node/1', L + R)


def _k(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def MTH(leaves) -> bytes:
    n = len(leaves)
    if n == 0:
        return CKPT_EMPTY
    if n == 1:
        return leaves[0]
    k = _k(n)
    return M(MTH(leaves[:k]), MTH(leaves[k:]))


def peaks_of(leaves):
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
    peaks = list(peaks)
    c, t = C_N, N
    while t & 1:
        c = M(peaks.pop(), c)
        t >>= 1
    peaks.append(c)
    return fold_right(peaks), peaks


# --- RFC 9162 §2.1.3 inclusion -----------------------------------------------------------------
def inclusion_path(m: int, leaves):
    n = len(leaves)
    if n <= 1:
        return []
    k = _k(n)
    if m < k:
        return inclusion_path(m, leaves[:k]) + [MTH(leaves[k:])]
    return inclusion_path(m - k, leaves[k:]) + [MTH(leaves[:k])]


def verify_inclusion(leaf_index: int, tree_size: int, leaf_hash: bytes, path, root: bytes) -> bool:
    """RFC 9162 §2.1.3.2 verbatim with SealLink node hash M."""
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


# --- RFC 9162 §2.1.4 consistency ---------------------------------------------------------------
def _subproof(m: int, leaves, b: bool):
    n = len(leaves)
    if m == n:
        return [] if b else [MTH(leaves)]
    k = _k(n)
    if m <= k:
        return _subproof(m, leaves[:k], b) + [MTH(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [MTH(leaves[:k])]


def consistency_proof(m: int, leaves):
    n = len(leaves)
    assert 0 < m < n
    return _subproof(m, leaves, True)


def _rfc9162_core(first, second, first_root, second_root, path, init_mode='rfc'):
    """0 < first < second core.  init_mode:
       'rfc'     : RFC 9162 §2.1.4.2 verbatim (prepend first_root iff first is a power of 2; fr=sr=path[0]).
       'literal' : SPEC-05:195 rule (v) as literally worded: 'initializing fr = sr = proof[0] if m is a power of
                   two else first_root, folding remaining proof[i]'."""
    path = list(path)
    if init_mode == 'rfc':
        if len(path) == 0:  # step 1
            return False
        if first & (first - 1) == 0:  # step 2
            path = [first_root] + path
        fr = sr = path[0]
        rest = path[1:]
    else:
        if first & (first - 1) == 0:
            if not path:
                return False
            fr = sr = path[0]
            rest = path[1:]
        else:
            fr = sr = first_root
            rest = path
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    for c in rest:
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
    return sn == 0 and fr == first_root and sr == second_root


def verify_consistency_spec(first, second, first_root, second_root, path, init_mode='rfc') -> bool:
    """SPEC-05:195 rules (i)-(v) on top of the RFC 9162 core."""
    if first == 0:                       # (i)
        return False
    if first > second:                   # (ii)
        return False
    if len(path) > 64:                   # (iv) length
        return False
    if first == second:                  # (iii)
        return len(path) == 0 and first_root == second_root
    # (v) + (iv) trailing: the RFC loop consumes every element; a trailing hash makes sn==0 fail or roots differ
    return _rfc9162_core(first, second, first_root, second_root, path, init_mode)


def verify_consistency_rfc6962_style(first, second, first_root, second_root, path) -> bool:
    """transparency-dev style variant (m==0 trivially consistent iff empty proof)."""
    if first > second:
        return False
    if first == second:
        return len(path) == 0 and first_root == second_root
    if first == 0:
        return len(path) == 0
    return _rfc9162_core(first, second, first_root, second_root, path, 'rfc')


# ----------------------------------------------------------------------------- SPEC-05 §6 item 3 SMT
SMT_D = [H_tag('seallink-smt-empty/1', b'')]
for _h in range(1, 257):
    SMT_D.append(H_tag('seallink-smt-node/1', SMT_D[_h - 1] + SMT_D[_h - 1]))


def smt_key(denial_key: str) -> bytes:
    return sha256(denial_key.encode('utf-8'))


def smt_leaf(k32, v32):
    return H_tag('seallink-smt-leaf/1', k32 + v32)


def smt_node(L, R):
    return H_tag('seallink-smt-node/1', L + R)


def _bit(b32, d):
    return (b32[d >> 3] >> (7 - (d & 7))) & 1


def smt_verify(proof) -> bool:
    k = smt_key(proof['key_str'])
    bm = bytes.fromhex(proof['bitmap_hex'])
    sibs = [bytes.fromhex(s) for s in proof['siblings']]
    if len(sibs) != sum(bin(x).count('1') for x in bm):
        return False
    if proof['state'] == 'included':
        if 'value' not in proof:
            return False
        cur = smt_leaf(k, bytes.fromhex(proof['value']))
    else:
        if 'value' in proof:
            return False
        cur = SMT_D[0]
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


def hx(b):
    return b.hex()


def load_json(path):
    with open(path, encoding='utf-8') as f:
        return json.load(f)


# ----------------------------------------------------------------------------- draft.23 SPEC-05:195 rule (v), literal
def verify_consistency_d23_literal(first, second, first_root, second_root, path) -> bool:
    """SPEC-05:195 (draft.23) rules (i)-(v) implemented word-for-word:
      (i) m == 0 -> invalid; (ii) m > n -> invalid; (iii) m == n (m >= 1) valid iff proof == [] and roots equal;
      (iv) len(proof) > 64 or any trailing unconsumed proof hash -> invalid;
      (v) 0 < m < n: fn = m - 1, sn = n - 1, shift right while fn & 1; if m is a power of two initialize
          fr = sr = first_root and fold proof[0..], else require len(proof) >= 1, fr = sr = proof[0], fold proof[1..];
          each c folded per RFC 9162 §2.1.4.2 step 6 with M; require sn == 0, fr == first_root, sr == second_root."""
    m, n = first, second
    if m == 0:
        return False
    if m > n:
        return False
    if len(path) > 64:
        return False
    if m == n:
        return len(path) == 0 and first_root == second_root
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if m & (m - 1) == 0:
        fr = sr = first_root
        rest = list(path)
    else:
        if len(path) < 1:
            return False
        fr = sr = path[0]
        rest = list(path[1:])
    for c in rest:
        if sn == 0:          # (iv) trailing unconsumed hash / RFC step 6 'if sn is 0 ... fail'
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
    return sn == 0 and fr == first_root and sr == second_root

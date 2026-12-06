"""Clean-room RFC 9162 helpers for SealLink checkpoint trees (slice A, draft.23).

Sources: SPEC-05:185 (C_i leaf, M(L,R), empty root, right-fold of peaks), SPEC-05:195 rules (i)-(v),
RFC 9162 §2.1.1 (MTH), §2.1.3 (inclusion), §2.1.4.1/§2.1.4.2 (consistency proof generation / verification).
No implementation code was read.
"""
import hashlib


def sha256(b):
    return hashlib.sha256(b).digest()


def htag(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)


def node(left, right):  # SPEC-05:185 M(L, R) = H_tag("seallink-log-ckpt-node/1", L || R)
    return htag("seallink-log-ckpt-node/1", left + right)


EMPTY_ROOT = htag("seallink-log-ckpt-empty/1", b"")


def leaf(i, state_id32):  # SPEC-05:185 C_i = H_tag("seallink-log-ckpt-leaf/1", uint64_be(i + 1) || checkpoint_state_id_32B)
    return htag("seallink-log-ckpt-leaf/1", (i + 1).to_bytes(8, "big") + state_id32)


def largest_pow2_lt(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves):  # RFC 9162 §2.1.1 with leaves already hashed (C_i) and SealLink node/empty tags
    if not leaves:
        return EMPTY_ROOT
    if len(leaves) == 1:
        return leaves[0]
    k = largest_pow2_lt(len(leaves))
    return node(mth(leaves[:k]), mth(leaves[k:]))


def inclusion_proof(m, leaves):  # RFC 9162 §2.1.3.1 PATH(m, D[n])
    n = len(leaves)
    if n == 1:
        return []
    k = largest_pow2_lt(n)
    if m < k:
        return inclusion_proof(m, leaves[:k]) + [mth(leaves[k:])]
    return inclusion_proof(m - k, leaves[k:]) + [mth(leaves[:k])]


def verify_inclusion(leaf_index, tree_size, leaf_hash, root, path):  # RFC 9162 §2.1.3.2
    if leaf_index >= tree_size:
        return False
    fn, sn, r = leaf_index, tree_size - 1, leaf_hash
    for p in path:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = node(p, r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def consistency_proof(m, leaves):  # RFC 9162 §2.1.4.1 PROOF(m, D[n]) = SUBPROOF(m, D[n], true)
    def sub(m, d, b):
        n = len(d)
        if m == n:
            return [] if b else [mth(d)]
        k = largest_pow2_lt(n)
        if m <= k:
            return sub(m, d[:k], b) + [mth(d[k:])]
        return sub(m - k, d[k:], False) + [mth(d[:k])]
    return sub(m, leaves, True)


def _fold_rfc(fn, sn, fr, sr, rest):
    """RFC 9162 §2.1.4.2 step 6 (with HASH(0x01||L||R) replaced by SealLink M(L, R))."""
    for c in rest:
        if sn == 0:
            return None
        if (fn & 1) or fn == sn:
            fr = node(c, fr)
            sr = node(c, sr)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return fn, sn, fr, sr


def verify_consistency_rfc(m, n, first_root, second_root, proof):
    """Reference reading: SPEC-05:195 edge rules (i)-(iv) + RFC 9162 §2.1.4.2 steps 1-7 verbatim."""
    if m == 0 or m > n or len(proof) > 64:
        return False
    if m == n:
        return proof == [] and first_root == second_root
    if not proof:                                   # RFC step 1
        return False
    path = list(proof)
    if (m & (m - 1)) == 0:                          # RFC step 2: power of two -> prepend first_hash
        path = [first_root] + path
    fn, sn = m - 1, n - 1                           # RFC step 3
    while fn & 1:                                   # RFC step 4
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]                               # RFC step 5
    res = _fold_rfc(fn, sn, fr, sr, path[1:])       # RFC step 6
    if res is None:
        return False
    fn, sn, fr, sr = res
    return sn == 0 and fr == first_root and sr == second_root  # RFC step 7


def verify_consistency_spec05_literal(m, n, first_root, second_root, proof, shift_sn=True):
    """SPEC-05:195 rules (i)-(v) implemented literally, in text order.

    (i)   m == 0 -> invalid
    (ii)  m > n -> invalid
    (iii) m == n (m >= 1) -> valid iff proof == [] AND first_root == second_root
    (iv)  len(proof) > 64 or any trailing unconsumed proof hash -> invalid
    (v)   0 < m < n: fn = m - 1, sn = n - 1, "shifting right while fn & 1"; if m is a power of two
          "initialize fr = sr = first_root and fold proof[0..]", "else require len(proof) >= 1, initialize
          fr = sr = proof[0], and fold proof[1..]" -- "folding each remaining c with M(L, R)" per "exact RFC 9162
          §2.1.4.2 decomposition" -- "requiring sn == 0, fr == first_root, and sr == second_root".
    shift_sn=False models the alternative literal reading where "shifting right while fn & 1" shifts fn only.
    A hash met while sn == 0 is a 'trailing unconsumed proof hash' (rule iv).
    """
    if m == 0:                                      # (i)
        return False
    if m > n:                                       # (ii)
        return False
    if m == n:                                      # (iii)
        return proof == [] and first_root == second_root
    if len(proof) > 64:                             # (iv) first half
        return False
    fn, sn = m - 1, n - 1                           # (v)
    while fn & 1:
        fn >>= 1
        if shift_sn:
            sn >>= 1
    if (m & (m - 1)) == 0:
        fr = sr = first_root
        rest = list(proof)
    else:
        if len(proof) < 1:
            return False
        fr = sr = proof[0]
        rest = list(proof[1:])
    res = _fold_rfc(fn, sn, fr, sr, rest)
    if res is None:                                 # (iv) second half: trailing unconsumed hash
        return False
    fn, sn, fr, sr = res
    return sn == 0 and fr == first_root and sr == second_root


def verify_consistency_d22_text(m, n, first_root, second_root, proof):
    """draft.22 SPEC-05:195 wording ('initializing fr = sr = proof[0] if m is a power of two else first_root,
    folding remaining proof[i]'), literal reading A (remaining = proof[1:]) -- kept for the regression baseline."""
    if m == 0 or m > n or len(proof) > 64:
        return False
    if m == n:
        return proof == [] and first_root == second_root
    if not proof:
        return False
    pow2 = (m & (m - 1)) == 0
    fr = sr = proof[0] if pow2 else first_root
    rest = list(proof[1:])
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    res = _fold_rfc(fn, sn, fr, sr, rest)
    if res is None:
        return False
    fn, sn, fr, sr = res
    return sn == 0 and fr == first_root and sr == second_root

#!/usr/bin/env python3
"""REFERENCE ONLY: NOT CONSTANT TIME. NEVER USE FOR PRODUCTION KEY CUSTODY OR SIGNING.

Pure stdlib FIPS 204 / FIPS 205 verification and deterministic public test harness.
Production must use audited constant-time FIPS implementations with hedged/randomized
signing and verify-after-sign. The deterministic APIs here are for public fixtures.
Final standards: https://doi.org/10.6028/NIST.FIPS.204 and
https://doi.org/10.6028/NIST.FIPS.205 (August 2024), not round-3 Dilithium.
"""
import argparse
import ctypes
import functools
import hashlib
import hmac
import json
import os
from pathlib import Path


# FIPS 204 Table 1: k,l,eta,tau,gamma1,gamma2,omega,challenge bytes.
_ML = {
    'ml-dsa-44': (4, 4, 2, 39, 1 << 17, 95232, 80, 32),
    'ml-dsa-65': (6, 5, 4, 49, 1 << 19, 261888, 55, 48),
    'ml-dsa-87': (8, 7, 2, 60, 1 << 19, 261888, 75, 64),
}
ALGORITHMS = {
    'ml-dsa-44': {'pk_bytes': 1312, 'sk_bytes': 2560, 'sig_bytes': 2420},
    'ml-dsa-65': {'pk_bytes': 1952, 'sk_bytes': 4032, 'sig_bytes': 3309},
    'ml-dsa-87': {'pk_bytes': 2592, 'sk_bytes': 4896, 'sig_bytes': 4627},
    'slh-dsa-sha2-128s': {'pk_bytes': 32, 'sk_bytes': 64, 'sig_bytes': 7856},
    'slh-dsa-sha2-192s': {'pk_bytes': 48, 'sk_bytes': 96, 'sig_bytes': 16224},
}
_Q = 8380417
_ZETAS = tuple(pow(1753, int(f'{i:08b}'[::-1], 2), _Q) for i in range(256))


def _shake(data, size):
    return hashlib.shake_256(data).digest(size)


class _XOF:
    """hashlib SHAKE prefix reader; extend geometrically without changing output."""
    def __init__(self, data, bits=256):
        self.h = (hashlib.shake_256 if bits == 256 else hashlib.shake_128)(data)
        self.buf = self.h.digest(1024)
        self.pos = 0

    def read(self, n):
        end = self.pos + n
        if end > len(self.buf):
            self.buf = self.h.digest(max(end, 2 * len(self.buf)))
        out = self.buf[self.pos:end]
        self.pos = end
        return out


def _ntt(poly, inverse=False):
    a = poly[:]
    k, step = (256, 1) if inverse else (0, 128)
    while step < 256 if inverse else step > 0:
        for start in range(0, 256, 2 * step):
            k += -1 if inverse else 1
            z = -_ZETAS[k] if inverse else _ZETAS[k]
            for j in range(start, start + step):
                x, y = a[j], a[j + step]
                if inverse:
                    a[j], a[j + step] = (x + y) % _Q, (z * (x - y)) % _Q
                else:
                    t = z * y
                    a[j], a[j + step] = (x + t) % _Q, (x - t) % _Q
        step = step * 2 if inverse else step // 2
    return [(x * 8347681) % _Q for x in a] if inverse else a


def _add(a, b):
    return [(x + y) % _Q for x, y in zip(a, b)]


def _sub(a, b):
    return [(x - y) % _Q for x, y in zip(a, b)]


def _mul(a, b):
    return [(x * y) % _Q for x, y in zip(a, b)]


def _norm(poly, bound):
    return any(abs((x + (_Q // 2)) % _Q - (_Q // 2)) >= bound for x in poly)


def _pack(poly, bits, upper=None):
    values = poly if upper is None else [(upper - x) % _Q for x in poly]
    v = 0
    for x in reversed(values):
        if not 0 <= x < (1 << bits):
            raise ValueError('coefficient outside encoding range')
        v = (v << bits) | x
    return v.to_bytes(32 * bits, 'little')


def _unpack(data, bits, upper=None):
    if len(data) != 32 * bits:
        raise ValueError('incorrect polynomial length')
    v, mask = int.from_bytes(data, 'little'), (1 << bits) - 1
    p = [(v >> (i * bits)) & mask for i in range(256)]
    return p if upper is None else [upper - x for x in p]


def _decompose(x, gamma2):
    x %= _Q
    alpha = 2 * gamma2
    low = x % alpha
    if low > gamma2:
        low -= alpha
    if x - low == _Q - 1:
        return 0, low - 1
    return (x - low) // alpha, low


@functools.lru_cache(maxsize=64)
def _matrix(rho, k, l):
    # FIPS 204 ExpandA / RejNTTPoly; matrix entries are already NTT values.
    matrix = []
    for i in range(k):
        row = []
        for j in range(l):
            stream, p = _XOF(rho + bytes((j, i)), 128), []
            while len(p) < 256:
                x = int.from_bytes(stream.read(3), 'little') & 0x7fffff
                if x < _Q:
                    p.append(x)
            row.append(tuple(p))
        matrix.append(tuple(row))
    return tuple(matrix)


def _matmul(matrix, vec):
    return [_ntt([sum(row[j][i] * vec[j][i] for j in range(len(vec))) % _Q
                  for i in range(256)], True) for row in matrix]


def _small(seed, nonce, eta):
    stream, p = _XOF(seed + nonce.to_bytes(2, 'little')), []
    while len(p) < 256:
        b = stream.read(1)[0]
        for x in (b & 15, b >> 4):
            if eta == 2 and x < 15:
                p.append(eta - (x % 5))
            elif eta == 4 and x < 9:
                p.append(eta - x)
    return p[:256]


def _ball(seed, tau):
    stream = _XOF(seed)
    signs = int.from_bytes(stream.read(8), 'little')
    p = [0] * 256
    for i in range(256 - tau, 256):
        j = stream.read(1)[0]
        while j > i:
            j = stream.read(1)[0]
        p[i], p[j] = p[j], 1 - 2 * (signs & 1)
        signs >>= 1
    return p


def _ml_keygen(alg, seed):
    k, l, eta, _, _, _, _, _ = _ML[alg]
    expanded = _shake(seed + bytes((k, l)), 128)
    rho, rhop, K = expanded[:32], expanded[32:96], expanded[96:]
    s1 = [_small(rhop, i, eta) for i in range(l)]
    s2 = [_small(rhop, l + i, eta) for i in range(k)]
    t = [_add(x, y) for x, y in zip(_matmul(_matrix(rho, k, l), [_ntt(x) for x in s1]), s2)]
    t1 = [[(x + 4095) >> 13 for x in p] for p in t]
    t0 = [[x - (y << 13) for x, y in zip(p, hi)] for p, hi in zip(t, t1)]
    pk = rho + b''.join(_pack(p, 10) for p in t1)
    bits = 3 if eta == 2 else 4
    sk = rho + K + _shake(pk, 64) + b''.join(_pack(p, bits, eta) for p in s1 + s2)
    sk += b''.join(_pack(p, 13, 4096) for p in t0)
    return pk, sk


def _ml_unpack_sk(alg, sk):
    k, l, eta, _, _, _, _, _ = _ML[alg]
    bits = 3 if eta == 2 else 4
    off, polys = 128, []
    for _ in range(k + l):
        p = _unpack(sk[off:off + bits * 32], bits, eta)
        if any(abs(x) > eta for x in p):
            raise ValueError('noncanonical secret coefficient')
        polys.append(p)
        off += bits * 32
    t0 = [_unpack(sk[off + i * 416:off + (i + 1) * 416], 13, 4096) for i in range(k)]
    return sk[:32], sk[32:64], sk[64:128], polys[:l], polys[l:], t0


def _ml_sign(alg, sk, msg, rnd):
    k, l, eta, tau, g1, g2, omega, cb = _ML[alg]
    rho, K, tr, s1, s2, t0 = _ml_unpack_sk(alg, sk)
    matrix = _matrix(rho, k, l)
    s1, s2, t0 = ([_ntt(p) for p in v] for v in (s1, s2, t0))
    mu = _shake(tr + msg, 64)
    rhop, nonce = _shake(K + rnd + mu, 64), 0
    bits = 18 if g1 == 1 << 17 else 20
    while nonce + l <= 65536:
        y = [_unpack(_shake(rhop + (nonce + i).to_bytes(2, 'little'), bits * 32), bits, g1) for i in range(l)]
        nonce += l
        w = _matmul(matrix, [_ntt(p) for p in y])
        w1 = [[_decompose(x, g2)[0] for x in p] for p in w]
        ch = _shake(mu + b''.join(_pack(p, 6 if g2 == 95232 else 4) for p in w1), cb)
        c = _ntt(_ball(ch, tau))
        z = [_add(p, _ntt(_mul(c, s), True)) for p, s in zip(y, s1)]
        if any(_norm(p, g1 - tau * eta) for p in z):
            continue
        r = [_sub(p, _ntt(_mul(c, s), True)) for p, s in zip(w, s2)]
        if any(_norm([_decompose(x, g2)[1] for x in p], g2 - tau * eta) for p in r):
            continue
        ct = [_ntt(_mul(c, p), True) for p in t0]
        if any(_norm(p, g2) for p in ct):
            continue
        indices, offsets = [], []
        for p, t in zip(r, ct):
            indices.extend(i for i, (x, y0) in enumerate(zip(p, t))
                           if _decompose(x, g2)[0] != _decompose(x + y0, g2)[0])
            offsets.append(len(indices))
        if len(indices) <= omega:
            return ch + b''.join(_pack(p, bits, g1) for p in z) + bytes(indices + [0] * (omega - len(indices)) + offsets)
    raise ValueError('ML-DSA signing nonce exhausted')


def _ml_verify(alg, pk, msg, sig):
    k, l, eta, tau, g1, g2, omega, cb = _ML[alg]
    bits = 18 if g1 == 1 << 17 else 20
    ch, hb = sig[:cb], sig[-omega-k:]
    z = [_unpack(sig[cb + i * bits * 32:cb + (i + 1) * bits * 32], bits, g1) for i in range(l)]
    if any(_norm(p, g1 - tau * eta) for p in z):
        return False
    hints, start = [], 0
    for end in hb[omega:]:
        if end < start or end > omega:
            return False
        positions = hb[start:end]
        if any(a >= b for a, b in zip(positions, positions[1:])):
            return False
        hints.append(set(positions))
        start = end
    if any(hb[start:omega]):
        return False
    t1 = [_unpack(pk[32 + i * 320:32 + (i + 1) * 320], 10) for i in range(k)]
    az = _matmul(_matrix(pk[:32], k, l), [_ntt(p) for p in z])
    c = _ntt(_ball(ch, tau))
    w = [_sub(p, _ntt(_mul(c, _ntt([x << 13 for x in t])), True)) for p, t in zip(az, t1)]
    wh = []
    modulus = (_Q - 1) // (2 * g2)
    for p, hint in zip(w, hints):
        values = []
        for i, x in enumerate(p):
            high, low = _decompose(x, g2)
            values.append((high + (1 if low > 0 else -1)) % modulus if i in hint else high)
        wh.append(values)
    mu = _shake(_shake(pk, 64) + msg, 64)
    return hmac.compare_digest(ch, _shake(mu + b''.join(_pack(p, 6 if g2 == 95232 else 4) for p in wh), cb))

# SLH tree/address routines adapted from Markku-Juhani O. Saarinen,
# https://github.com/gmh5225/slh-dsa-py/blob/3d880b073cb47fb36a4a5d5635486e05421adbe3/slh_dsa.py
# slh-dsa-py, revision 3d880b073cb47fb36a4a5d5635486e05421adbe3.
# Final FIPS 205 context, seed APIs and SHA2 implementation added here.
# MIT License
#
# Copyright (c) 2023 Markku-Juhani O. Saarinen
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

class ADRS:
    #   type constants
    WOTS_HASH   = 0
    WOTS_PK     = 1
    TREE        = 2
    FORS_TREE   = 3
    FORS_ROOTS  = 4
    WOTS_PRF    = 5
    FORS_PRF    = 6

    def __init__(self, a=32):
        """Initialize."""
        self.a = bytearray(a)

    def copy(self):
        """ Make a copy of self."""
        return ADRS(self.a)

    def set_layer_address(self, x):
        """ Set layer address."""
        self.a[ 0: 4] = x.to_bytes(4, byteorder='big')

    def set_tree_address(self, x):
        """ Set tree address."""
        self.a[ 4:16] = x.to_bytes(12, byteorder='big')

    def set_key_pair_address(self, x):
        """ Set key pair Address."""
        self.a[20:24] = x.to_bytes(4, byteorder='big')

    def get_key_pair_address(self):
        """ Get key pair Address."""
        return int.from_bytes(self.a[20:24], byteorder='big')

    def set_tree_height(self, x):
        """ Set FORS tree height."""
        self.a[24:28] = x.to_bytes(4, byteorder='big')

    def set_chain_address(self, x):
        """ Set WOTS+ chain address -- Fig 7."""
        self.a[24:28] = x.to_bytes(4, byteorder='big')

    def set_tree_index(self, x):
        """ Set FORS tree index."""
        self.a[28:32] = x.to_bytes(4, byteorder='big')

    def get_tree_index(self):
        """ Get FORS tree index."""
        return int.from_bytes(self.a[28:32], byteorder='big')

    def set_hash_address(self, x):
        """ Set WOTS+ hash address."""
        self.a[28:32] = x.to_bytes(4, byteorder='big')

    def set_type_and_clear(self, t):
        """ The member function ADRS.setTypeAndClear(Y) for addresses sets
            the type of the ADRS to Y and sets the fnal 12 bytes of the ADRS
            to zero."""
        self.a[16:20] = t.to_bytes(4, byteorder='big')
        for i in range(12):
            self.a[20 + i] = 0

    def adrs(self):
        """ Return the ADRS as bytes."""
        return self.a

    def adrsc(self):
        """ Compressed address ADRDc used for SHA-2."""
        return self.a[3:4] + self.a[8 : 16] + self.a[19:20] + self.a[20:32]

class _SLH:
    def __init__(self, n, a, k, m):
        self.n, self.a, self.k, self.m = n, a, k, m
        self.h, self.d, self.hp, self.lg_w, self.w = 63, 7, 9, 4, 16
        self.len1, self.len2, self.len = 2*n, 3, 2*n+3
        self.pk_sz, self.sk_sz = 2*n, 4*n
        self.sig_sz = (1 + k*(1+a) + self.h + self.d*self.len)*n

    def _hash(self, data, wide=False):
        return (hashlib.sha512 if wide else hashlib.sha256)(data).digest()

    def h_msg(self, r, seed, root, msg):
        # FIPS 205 11.2.1 / 11.2.2: SHA512 for categories 3/5.
        wide = self.n != 16
        v = r + seed + self._hash(r + seed + root + msg, wide)
        size = 64 if wide else 32
        return b''.join(self._hash(v + i.to_bytes(4, 'big'), wide)
                        for i in range((self.m + size - 1)//size))[:self.m]

    def prf(self, seed, secret, adrs):
        return hashlib.sha256(seed + bytes(64-self.n) + adrs.adrsc() + secret).digest()[:self.n]

    def prf_msg(self, secret, rand, msg):
        return hmac.digest(secret, rand + msg, 'sha256' if self.n == 16 else 'sha512')[:self.n]

    def f(self, seed, adrs, msg):
        return hashlib.sha256(seed + bytes(64-self.n) + adrs.adrsc() + msg).digest()[:self.n]

    def hh(self, seed, adrs, msg):
        if self.n == 16:
            return self.f(seed, adrs, msg)
        return hashlib.sha512(seed + bytes(128-self.n) + adrs.adrsc() + msg).digest()[:self.n]

    tl = hh

    def keygen_internal(self, sk_seed, sk_prf, pk_seed):
        adrs = ADRS()
        adrs.set_layer_address(self.d-1)
        root = self.xmss_node(sk_seed, 0, self.hp, pk_seed, adrs)
        return pk_seed + root, sk_seed + sk_prf + pk_seed + root

    def to_int(self, s, n):
        t = 0
        for i in range(n):
            t = (t << 8) + int(s[i])
        return t

    def to_byte(self, x, n):
        t = x
        s = bytearray(n)
        for i in range(n):
            s[n - 1 - i] = t & 255
            t >>= 8
        return s

    def base_2b(self, s, b, out_len):
        i = 0
        c = 0
        t = 0
        v = []
        m = (1 << b) - 1
        for j in range(out_len):
            while c < b:
                t = (t << 8) + int(s[i])
                i += 1
                c += 8
            c -= b
            v += [t >> c & m]
        return v

    def chain(self, x, i, s, pk_seed, adrs):
        if i + s >= self.w:
            return None
        t = x
        for j in range(i, i + s):
            adrs.set_hash_address(j)
            t = self.f(pk_seed, adrs, t)
        return t

    def wots_pkgen(self, sk_seed, pk_seed, adrs):
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(ADRS.WOTS_PRF)
        sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        tmp = b''
        for i in range(self.len):
            sk_adrs.set_chain_address(i)
            sk = self.prf(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain_address(i)
            tmp += self.chain(sk, 0, self.w - 1, pk_seed, adrs)
        wotspk_adrs = adrs.copy()
        wotspk_adrs.set_type_and_clear(ADRS.WOTS_PK)
        wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        pk = self.tl(pk_seed, wotspk_adrs, tmp)
        return pk

    def wots_sign(self, m, sk_seed, pk_seed, adrs):
        csum = 0
        msg = self.base_2b(m, self.lg_w, self.len1)
        for i in range(self.len1):
            csum += self.w - 1 - msg[i]
        csum <<= (8 - self.len2 * self.lg_w % 8) % 8
        msg += self.base_2b(self.to_byte(csum, (self.len2 * self.lg_w + 7) // 8), self.lg_w, self.len2)
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(ADRS.WOTS_PRF)
        sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        sig = b''
        for i in range(self.len):
            sk_adrs.set_chain_address(i)
            sk = self.prf(pk_seed, sk_seed, sk_adrs)
            adrs.set_chain_address(i)
            sig += self.chain(sk, 0, msg[i], pk_seed, adrs)
        return sig

    def wots_pk_from_sig(self, sig, m, pk_seed, adrs):
        csum = 0
        msg = self.base_2b(m, self.lg_w, self.len1)
        for i in range(self.len1):
            csum += self.w - 1 - msg[i]
        csum <<= (8 - self.len2 * self.lg_w % 8) % 8
        msg += self.base_2b(self.to_byte(csum, (self.len2 * self.lg_w + 7) // 8), self.lg_w, self.len2)
        tmp = b''
        for i in range(self.len):
            adrs.set_chain_address(i)
            tmp += self.chain(sig[i * self.n:(i + 1) * self.n], msg[i], self.w - 1 - msg[i], pk_seed, adrs)
        wots_pk_adrs = adrs.copy()
        wots_pk_adrs.set_type_and_clear(ADRS.WOTS_PK)
        wots_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        pk_sig = self.tl(pk_seed, wots_pk_adrs, tmp)
        return pk_sig

    def xmss_sign(self, m, sk_seed, idx, pk_seed, adrs):
        auth = b''
        for j in range(self.hp):
            k = idx >> j ^ 1
            auth += self.xmss_node(sk_seed, k, j, pk_seed, adrs)
        adrs.set_type_and_clear(ADRS.WOTS_HASH)
        adrs.set_key_pair_address(idx)
        sig = self.wots_sign(m, sk_seed, pk_seed, adrs)
        sig_xmss = sig + auth
        return sig_xmss

    def xmss_node(self, sk_seed, i, z, pk_seed, adrs):
        if z > self.hp or i >= 2 ** (self.hp - z):
            return None
        if z == 0:
            adrs.set_type_and_clear(ADRS.WOTS_HASH)
            adrs.set_key_pair_address(i)
            node = self.wots_pkgen(sk_seed, pk_seed, adrs)
        else:
            lnode = self.xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
            rnode = self.xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
            adrs.set_type_and_clear(ADRS.TREE)
            adrs.set_tree_height(z)
            adrs.set_tree_index(i)
            node = self.hh(pk_seed, adrs, lnode + rnode)
        return node

    def xmss_pk_from_sig(self, idx, sig_xmss, m, pk_seed, adrs):
        adrs.set_type_and_clear(ADRS.WOTS_HASH)
        adrs.set_key_pair_address(idx)
        sig = sig_xmss[0:self.len * self.n]
        auth = sig_xmss[self.len * self.n:]
        node_0 = self.wots_pk_from_sig(sig, m, pk_seed, adrs)
        adrs.set_type_and_clear(ADRS.TREE)
        adrs.set_tree_index(idx)
        for k in range(self.hp):
            adrs.set_tree_height(k + 1)
            auth_k = auth[k * self.n:(k + 1) * self.n]
            if idx >> k & 1 == 0:
                adrs.set_tree_index(adrs.get_tree_index() // 2)
                node_1 = self.hh(pk_seed, adrs, node_0 + auth_k)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                node_1 = self.hh(pk_seed, adrs, auth_k + node_0)
            node_0 = node_1
        return node_0

    def ht_sign(self, m, sk_seed, pk_seed, i_tree, i_leaf):
        adrs = ADRS()
        adrs.set_tree_address(i_tree)
        sig_tmp = self.xmss_sign(m, sk_seed, i_leaf, pk_seed, adrs)
        sig_ht = sig_tmp
        root = self.xmss_pk_from_sig(i_leaf, sig_tmp, m, pk_seed, adrs)
        hp_m = (1 << self.hp) - 1
        for j in range(1, self.d):
            i_leaf = i_tree & hp_m
            i_tree = i_tree >> self.hp
            adrs.set_layer_address(j)
            adrs.set_tree_address(i_tree)
            sig_tmp = self.xmss_sign(root, sk_seed, i_leaf, pk_seed, adrs)
            sig_ht += sig_tmp
            if j < self.d - 1:
                root = self.xmss_pk_from_sig(i_leaf, sig_tmp, root, pk_seed, adrs)
        return sig_ht

    def ht_verify(self, m, sig_ht, pk_seed, i_tree, i_leaf, pk_root):
        adrs = ADRS()
        adrs.set_tree_address(i_tree)
        sig_tmp = sig_ht[0:(self.hp + self.len) * self.n]
        node = self.xmss_pk_from_sig(i_leaf, sig_tmp, m, pk_seed, adrs)
        hp_m = (1 << self.hp) - 1
        for j in range(1, self.d):
            i_leaf = i_tree & hp_m
            i_tree = i_tree >> self.hp
            adrs.set_layer_address(j)
            adrs.set_tree_address(i_tree)
            sig_tmp = sig_ht[j * (self.hp + self.len) * self.n:(j + 1) * (self.hp + self.len) * self.n]
            node = self.xmss_pk_from_sig(i_leaf, sig_tmp, node, pk_seed, adrs)
        return node == pk_root

    def fors_sk_gen(self, sk_seed, pk_seed, adrs, idx):
        sk_adrs = adrs.copy()
        sk_adrs.set_type_and_clear(ADRS.FORS_PRF)
        sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        sk_adrs.set_tree_index(idx)
        return self.prf(pk_seed, sk_seed, sk_adrs)

    def fors_node(self, sk_seed, i, z, pk_seed, adrs):
        if z > self.a or i >= self.k << self.a - z:
            return None
        if z == 0:
            sk = self.fors_sk_gen(sk_seed, pk_seed, adrs, i)
            adrs.set_tree_height(0)
            adrs.set_tree_index(i)
            node = self.f(pk_seed, adrs, sk)
        else:
            lnode = self.fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
            rnode = self.fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
            adrs.set_tree_height(z)
            adrs.set_tree_index(i)
            node = self.hh(pk_seed, adrs, lnode + rnode)
        return node

    def fors_sign(self, md, sk_seed, pk_seed, adrs):
        sig_fors = b''
        indices = self.base_2b(md, self.a, self.k)
        for i in range(self.k):
            sig_fors += self.fors_sk_gen(sk_seed, pk_seed, adrs, (i << self.a) + indices[i])
            for j in range(self.a):
                s = indices[i] >> j ^ 1
                sig_fors += self.fors_node(sk_seed, (i << self.a - j) + s, j, pk_seed, adrs)
        return sig_fors

    def fors_pk_from_sig(self, sig_fors, md, pk_seed, adrs):

        def get_sk(sig_fors, i):
            return sig_fors[i * (self.a + 1) * self.n:(i * (self.a + 1) + 1) * self.n]

        def get_auth(sig_fors, i):
            return sig_fors[(i * (self.a + 1) + 1) * self.n:(i + 1) * (self.a + 1) * self.n]
        indices = self.base_2b(md, self.a, self.k)
        root = b''
        for i in range(self.k):
            sk = get_sk(sig_fors, i)
            adrs.set_tree_height(0)
            adrs.set_tree_index((i << self.a) + indices[i])
            node_0 = self.f(pk_seed, adrs, sk)
            auth = get_auth(sig_fors, i)
            for j in range(self.a):
                auth_j = auth[j * self.n:(j + 1) * self.n]
                adrs.set_tree_height(j + 1)
                if indices[i] >> j & 1 == 0:
                    adrs.set_tree_index(adrs.get_tree_index() // 2)
                    node_1 = self.hh(pk_seed, adrs, node_0 + auth_j)
                else:
                    adrs.set_tree_index((adrs.get_tree_index() - 1) // 2)
                    node_1 = self.hh(pk_seed, adrs, auth_j + node_0)
                node_0 = node_1
            root += node_0
        fors_pk_adrs = adrs.copy()
        fors_pk_adrs.set_type_and_clear(ADRS.FORS_ROOTS)
        fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
        pk = self.tl(pk_seed, fors_pk_adrs, root)
        return pk

    def split_digest(self, digest):
        ka1 = (self.k * self.a + 7) // 8
        md = digest[0:ka1]
        hd = self.h // self.d
        hhd = self.h - hd
        ka2 = ka1 + (hhd + 7) // 8
        i_tree = self.to_int(digest[ka1:ka2], (hhd + 7) // 8) % 2 ** hhd
        ka3 = ka2 + (hd + 7) // 8
        i_leaf = self.to_int(digest[ka2:ka3], (hd + 7) // 8) % 2 ** hd
        return (md, i_tree, i_leaf)

    def slh_sign(self, m, sk, opt_rand=None):
        adrs = ADRS()
        sk_seed = sk[0:self.n]
        sk_prf = sk[self.n:2 * self.n]
        pk_seed = sk[2 * self.n:3 * self.n]
        pk_root = sk[3 * self.n:]
        if opt_rand is None:
            opt_rand = pk_seed
        r = self.prf_msg(sk_prf, opt_rand, m)
        sig = r
        digest = self.h_msg(r, pk_seed, pk_root, m)
        md, i_tree, i_leaf = self.split_digest(digest)
        adrs.set_tree_address(i_tree)
        adrs.set_type_and_clear(ADRS.FORS_TREE)
        adrs.set_key_pair_address(i_leaf)
        sig_fors = self.fors_sign(md, sk_seed, pk_seed, adrs)
        sig += sig_fors
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        sig_ht = self.ht_sign(pk_fors, sk_seed, pk_seed, i_tree, i_leaf)
        sig += sig_ht
        return sig

    def slh_verify(self, m, sig, pk):
        if len(sig) != self.sig_sz or len(pk) != self.pk_sz:
            return False
        pk_seed = pk[:self.n]
        pk_root = pk[self.n:]
        adrs = ADRS()
        r = sig[0:self.n]
        sig_fors = sig[self.n:(1 + self.k * (1 + self.a)) * self.n]
        sig_ht = sig[(1 + self.k * (1 + self.a)) * self.n:]
        digest = self.h_msg(r, pk_seed, pk_root, m)
        md, i_tree, i_leaf = self.split_digest(digest)
        adrs.set_tree_address(i_tree)
        adrs.set_type_and_clear(ADRS.FORS_TREE)
        adrs.set_key_pair_address(i_leaf)
        pk_fors = self.fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        return self.ht_verify(pk_fors, sig_ht, pk_seed, i_tree, i_leaf, pk_root)

_SLH_SETS = {'slh-dsa-sha2-128s': _SLH(16, 12, 14, 30),
             'slh-dsa-sha2-192s': _SLH(24, 14, 17, 39)}


def _algorithm(alg):
    if type(alg) is not str or alg not in ALGORITHMS:
        raise ValueError('unsupported PQ algorithm')
    return ALGORITHMS[alg]


def _bytes(value, size=None):
    if type(value) is not bytes or (size is not None and len(value) != size):
        raise ValueError('invalid byte string or length')
    return value


def _message(msg, ctx):
    _bytes(msg)
    _bytes(ctx)
    if len(ctx) > 255:
        raise ValueError('FIPS context exceeds 255 bytes')
    return b'\x00' + bytes((len(ctx),)) + ctx + msg


def keygen(alg, seed, *extra_seeds):
    """Deterministic public fixture keygen. ML: xi32; SLH: 3 distinct n-byte inputs."""
    _algorithm(alg)
    if alg in _ML:
        if extra_seeds:
            raise ValueError('ML-DSA takes exactly one 32-byte xi')
        return _ml_keygen(alg, _bytes(seed, 32))
    engine = _SLH_SETS[alg]
    if len(extra_seeds) != 2:
        raise ValueError('SLH-DSA requires SK.seed, SK.prf and PK.seed separately')
    return engine.keygen_internal(*(_bytes(s, engine.n) for s in (seed,) + extra_seeds))


keygen_internal = keygen


def sign_internal(alg, sk, msg, randomness=None):
    """FIPS internal signature algorithm; explicit randomness only for public KATs."""
    sizes = _algorithm(alg)
    _bytes(sk, sizes['sk_bytes'])
    _bytes(msg)
    if alg in _ML:
        rnd = bytes(32) if randomness is None else _bytes(randomness, 32)
        return _ml_sign(alg, sk, msg, rnd)
    engine = _SLH_SETS[alg]
    if randomness is not None:
        _bytes(randomness, engine.n)
    return engine.slh_sign(msg, sk, randomness)


def sign(alg, sk, msg, ctx=b''):
    """Deterministic FIPS pure external signing for public fixtures only."""
    return sign_internal(alg, sk, _message(msg, ctx))


def verify_internal(alg, pk, msg, sig):
    """Pure Python FIPS internal verification; no context framing added."""
    try:
        sizes = _algorithm(alg)
        _bytes(pk, sizes['pk_bytes'])
        _bytes(sig, sizes['sig_bytes'])
        _bytes(msg)
        if alg in _ML:
            return _ml_verify(alg, pk, msg, sig)
        return _SLH_SETS[alg].slh_verify(msg, sig, pk)
    except (ValueError, TypeError, IndexError, OverflowError):
        return False


def verify(alg, pk, msg, ctx, sig):
    """FIPS pure external verification. Backend selection never silently falls back."""
    selected = backend_name()
    try:
        framed = _message(msg, ctx)
        sizes = _algorithm(alg)
        _bytes(pk, sizes['pk_bytes'])
        _bytes(sig, sizes['sig_bytes'])
    except (ValueError, TypeError):
        return False
    if selected == 'python':
        return verify_internal(alg, pk, framed, sig)
    return _openssl().verify(alg, pk, msg, ctx, sig)


def backend_name():
    name = os.environ.get('SEALLINK_PQC_BACKEND', 'python')
    if name not in ('python', 'openssl'):
        raise RuntimeError('SEALLINK_PQC_BACKEND must be python or openssl')
    if name == 'openssl':
        _openssl()
    return name


class _OSSLParam(ctypes.Structure):
    _fields_ = [('key', ctypes.c_char_p), ('data_type', ctypes.c_uint),
                ('data', ctypes.c_void_p), ('data_size', ctypes.c_size_t),
                ('return_size', ctypes.c_size_t)]


class _OpenSSL:
    """Independent, explicitly selected OpenSSL 3.5+ verification only."""
    def __init__(self, path):
        if Path(path).name == 'libcrypto.dylib':
            raise RuntimeError('unversioned macOS libcrypto.dylib is forbidden')
        if path != 'libcrypto.so.3' and not Path(path).is_absolute():
            raise RuntimeError('explicit libcrypto path must be absolute')
        try:
            self.lib = ctypes.CDLL(path)
            self.path = path
            def bind(name, result, *args):
                f = getattr(self.lib, name)
                f.restype, f.argtypes = result, list(args)
                return f
            ptr, size, string = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
            self.version = bind('OpenSSL_version_num', ctypes.c_ulong)()
            if self.version < 0x30500000:
                raise RuntimeError('OpenSSL 3.5.0 or newer required')
            self.new_key = bind('EVP_PKEY_new_raw_public_key_ex', ptr, ptr, string, string, ptr, size)
            self.free_key = bind('EVP_PKEY_free', None, ptr)
            self.new_ctx = bind('EVP_MD_CTX_new', ptr)
            self.free_ctx = bind('EVP_MD_CTX_free', None, ptr)
            self.init = bind('EVP_DigestVerifyInit_ex', ctypes.c_int, ptr, ptr, string, ptr, string, ptr, ctypes.POINTER(_OSSLParam))
            self.check = bind('EVP_DigestVerify', ctypes.c_int, ptr, ptr, size, ptr, size)
            self.new_private = bind('EVP_PKEY_new_raw_private_key_ex', ptr, ptr, string, string, ptr, size)
            self.sign_init = bind('EVP_DigestSignInit_ex', ctypes.c_int, ptr, ptr, string, ptr, string, ptr, ctypes.POINTER(_OSSLParam))
            self.sign_message = bind('EVP_DigestSign', ctypes.c_int, ptr, ptr, ctypes.POINTER(size), ptr, size)
        except (OSError, AttributeError) as e:
            raise RuntimeError('requested OpenSSL 3.5+ backend unavailable') from e

    def verify(self, alg, pk, msg, ctx, sig):
        key = self.new_key(None, alg.upper().encode('ascii'), None, pk, len(pk))
        if not key:
            raise RuntimeError('requested OpenSSL algorithm unavailable: ' + alg)
        md = None
        try:
            md = self.new_ctx()
            if not md:
                raise RuntimeError('OpenSSL context allocation failed')
            context_buf = ctypes.create_string_buffer(ctx)
            params = (_OSSLParam * 2)(
                _OSSLParam(b'context-string', 5, ctypes.cast(context_buf, ctypes.c_void_p), len(ctx), 0),
                _OSSLParam(None, 0, None, 0, 0))
            if self.init(md, None, None, None, None, key, params) != 1:
                raise RuntimeError('requested OpenSSL verification initialization failed: ' + alg)
            return self.check(md, sig, len(sig), msg, len(msg)) == 1
        finally:
            if md:
                self.free_ctx(md)
            self.free_key(key)

    def sign_kat(self, alg, sk, msg, ctx, internal=False):
        """Independent deterministic signer only for published public KAT inputs."""
        key = self.new_private(None, alg.upper().encode('ascii'), None, sk, len(sk))
        if not key:
            raise RuntimeError('OpenSSL public KAT private-key import failed: ' + alg)
        md = None
        try:
            md = self.new_ctx()
            if not md:
                raise RuntimeError('OpenSSL context allocation failed')
            context_buf = ctypes.create_string_buffer(ctx)
            deterministic, encoding = ctypes.c_int(1), ctypes.c_int(0 if internal else 1)
            params = (_OSSLParam * 4)(
                _OSSLParam(b'context-string', 5, ctypes.cast(context_buf, ctypes.c_void_p), len(ctx), 0),
                _OSSLParam(b'deterministic', 1, ctypes.cast(ctypes.pointer(deterministic), ctypes.c_void_p), ctypes.sizeof(deterministic), 0),
                _OSSLParam(b'message-encoding', 1, ctypes.cast(ctypes.pointer(encoding), ctypes.c_void_p), ctypes.sizeof(encoding), 0),
                _OSSLParam(None, 0, None, 0, 0))
            if self.sign_init(md, None, None, None, None, key, params) != 1:
                raise RuntimeError('OpenSSL public KAT sign initialization failed: ' + alg)
            size = ctypes.c_size_t(ALGORITHMS[alg]['sig_bytes'])
            output = ctypes.create_string_buffer(size.value)
            if self.sign_message(md, output, ctypes.byref(size), msg, len(msg)) != 1:
                raise RuntimeError('OpenSSL public KAT deterministic signing failed: ' + alg)
            return output.raw[:size.value]
        finally:
            if md:
                self.free_ctx(md)
            self.free_key(key)


@functools.lru_cache(maxsize=4)
def _load_openssl(path):
    return _OpenSSL(path)


def _openssl():
    return _load_openssl(os.environ.get('SEALLINK_OPENSSL_LIBCRYPTO', 'libcrypto.so.3'))


def official_kats(path=None):
    """Canonical public NIST ACVP inputs live only in suite Section A."""
    source = Path(path) if path is not None else Path(__file__).resolve().parents[1] / 'vectors/pqc-wire-v2.json'
    data = json.loads(source.read_text(encoding='utf-8'))
    return [row for row in data['primitive_kats'] if 'keygen' in row and 'siggen' in row]


def self_test(path=None):
    """Exact-byte NIST KATs, positive controls and malformed/context negatives.

    This always exercises Python internals, even when OpenSSL was selected for
    normal envelope verification. Deterministic signing runs only in this test
    or during fixture construction, never on a hot mutation scoring path.
    """
    rows = official_kats(path)
    if {r['alg'] for r in rows} != set(ALGORITHMS) or len(rows) != len(ALGORITHMS):
        raise AssertionError('KAT set must cover the exact five pure algorithms')
    results = []
    for row in rows:
        alg, kg = row['alg'], row['keygen']
        pk, sk = keygen(alg, *(bytes.fromhex(s) for s in kg['seeds_hex']))
        if hashlib.sha256(pk).hexdigest() != kg['pk_sha256'] or hashlib.sha256(sk).hexdigest() != kg['sk_sha256']:
            raise AssertionError(alg + ': official keygen mismatch')
        if {s['interface'] for s in row['siggen']} != {'internal', 'external'}:
            raise AssertionError(alg + ': missing internal/external KAT')
        for case in row['siggen']:
            secret, public, msg, ctx, sig = (bytes.fromhex(case[k]) for k in ('sk_hex', 'pk_hex', 'message_hex', 'context_hex', 'signature_hex'))
            internal_msg = _message(msg, ctx) if case['interface'] == 'external' else msg
            actual = sign_internal(alg, secret, internal_msg)
            if actual != sig:
                raise AssertionError(alg + ': official deterministic signature mismatch')
            # Exact official positive control; corruption and length controls must reject.
            if not verify_internal(alg, public, internal_msg, sig):
                raise AssertionError(alg + ': official signature rejected')
            flipped = bytes((sig[0] ^ 1,)) + sig[1:]
            for bad_sig in (flipped, sig[:-1], sig + b'\x00'):
                if verify_internal(alg, public, internal_msg, bad_sig):
                    raise AssertionError(alg + ': corrupt signature accepted')
            for bad_pk in (public[:-1], public + b'\x00'):
                if verify_internal(alg, bad_pk, internal_msg, sig):
                    raise AssertionError(alg + ': malformed public key accepted')
            if case['interface'] == 'external':
                wrong_ctx = bytes((ctx[0] ^ 1,)) + ctx[1:] if ctx else b'wrong'
                if verify_internal(alg, public, _message(msg, wrong_ctx), sig):
                    raise AssertionError(alg + ': wrong context accepted')
            results.append({'alg': alg, 'interface': case['interface'], 'status': 'pass'})
    return results



def cross_check_openssl(path=None):
    """Independent OpenSSL verification/re-sign against the official public KATs.

    This is an opt-in CI cross-check, separate from the Python self-test. All
    published SealLink pure envelopes are additionally checked by running the
    normal suite with SEALLINK_PQC_BACKEND=openssl and comparing NDJSON output.
    """
    if backend_name() != 'openssl':
        raise RuntimeError('cross-check requires SEALLINK_PQC_BACKEND=openssl')
    engine = _openssl()
    results = []
    for row in official_kats(path):
        alg = row['alg']
        for case in row['siggen']:
            sk, pk, msg, ctx, sig = (bytes.fromhex(case[k]) for k in ('sk_hex', 'pk_hex', 'message_hex', 'context_hex', 'signature_hex'))
            internal = case['interface'] == 'internal'
            if engine.sign_kat(alg, sk, msg, ctx, internal) != sig:
                raise AssertionError(alg + ': independent deterministic signing mismatch')
            if not internal:
                if not engine.verify(alg, pk, msg, ctx, sig):
                    raise AssertionError(alg + ': independent verification mismatch')
                wrong_ctx = bytes((ctx[0] ^ 1,)) + ctx[1:] if ctx else b'wrong'
                flipped = bytes((sig[0] ^ 1,)) + sig[1:]
                if engine.verify(alg, pk, msg, wrong_ctx, sig) or engine.verify(alg, pk, msg, ctx, flipped):
                    raise AssertionError(alg + ': independent negative control accepted')
            results.append({'alg': alg, 'interface': case['interface'], 'status': 'pass'})
    return {'backend': 'openssl', 'library': engine.path, 'version_num': hex(engine.version), 'kats': results}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--self-test', action='store_true', help='run exact official public ACVP keygen/sign/verify KATs in Python')
    mode.add_argument('--cross-check-openssl', action='store_true', help='independent opt-in official KAT verification and deterministic re-sign')
    parser.add_argument('--kat-file', type=Path, help='override canonical suite for isolated fixtures')
    args = parser.parse_args()
    if args.self_test:
        result = {'backend': 'python', 'selected_backend': backend_name(), 'kats': self_test(args.kat_file)}
    else:
        result = cross_check_openssl(args.kat_file)
    print(json.dumps(result, sort_keys=True))

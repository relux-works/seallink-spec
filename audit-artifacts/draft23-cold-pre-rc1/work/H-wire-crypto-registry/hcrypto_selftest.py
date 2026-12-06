#!/usr/bin/env python3
"""Known-answer self-test of the slice-H pure-Python crypto (hcrypto.py) before it is used as an oracle.

* BIP-340: official test vector 0 (sign with seckey=3, aux=0, msg=0 and verify) + 1 negative.
* Ed25519: RFC 8032 §7.1 TEST 1 and TEST 2 (key derivation, signing, verification) + negatives.
* P-256 ECDSA: RFC 6979 §A.2.5 (P-256, SHA-256, message "sample"): key derivation and deterministic k -> (r, s);
  verification of the low-S normalised signature over the pre-hashed digest; high-S rejected by the strict profile.
* SSHSIG: a fresh ssh-ed25519 key made with stock `ssh-keygen`, `ssh-keygen -Y sign -n seallink-v1` over a raw 32-byte
  digest, then verified with hcrypto over the 103-byte preimage (SPEC-01 §4.1) -- and a wrong-namespace control.
Exit 0 iff all pass. Offline, deterministic except for the throw-away ssh key (any key must pass).
"""
import base64
import hashlib
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hcrypto as C

fails = []


def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


# ---------------------------------------------------------------- BIP-340
def bip340_sign(sk, msg, aux):
    P = C._mul(sk, C.G1, C.P1, 0)
    d = sk if P[1] % 2 == 0 else C.N1 - sk
    t = (d ^ int.from_bytes(C.tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    px = P[0].to_bytes(32, "big")
    k0 = int.from_bytes(C.tagged("BIP0340/nonce", t + px + msg), "big") % C.N1
    R = C._mul(k0, C.G1, C.P1, 0)
    k = k0 if R[1] % 2 == 0 else C.N1 - k0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(C.tagged("BIP0340/challenge", rx + px + msg), "big") % C.N1
    return px, rx + ((k + e * d) % C.N1).to_bytes(32, "big")


px, sig = bip340_sign(3, bytes(32), bytes(32))
check("BIP-340 vector 0 pubkey", px.hex().upper() == "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
check("BIP-340 vector 0 signature", sig.hex().upper() == "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
check("BIP-340 vector 0 verifies", C.bip340_verify(px, bytes(32), sig))
check("BIP-340 wrong msg rejected", not C.bip340_verify(px, b"\x01" * 32, sig))


# ---------------------------------------------------------------- Ed25519 RFC 8032
def ed_pub_sign(seed, msg):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254

    def enc(P):
        zi = pow(P[2], -1, C.PE)
        x, y = P[0] * zi % C.PE, P[1] * zi % C.PE
        return (y | ((x & 1) << 255)).to_bytes(32, "little")
    A = enc(C._ed_mul(a, C.GE))
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % C.LE
    R = enc(C._ed_mul(r, C.GE))
    k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % C.LE
    return A, R + ((r + k * a) % C.LE).to_bytes(32, "little")


for name, seed, pk, msg, sg in [
    ("TEST 1", "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("TEST 2", "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]:
    A, S = ed_pub_sign(bytes.fromhex(seed), bytes.fromhex(msg))
    check(f"Ed25519 RFC 8032 {name} pubkey", A.hex() == pk)
    check(f"Ed25519 RFC 8032 {name} signature", S.hex() == sg)
    check(f"Ed25519 RFC 8032 {name} verifies", C.ed25519_verify_strict(bytes.fromhex(pk), bytes.fromhex(msg), bytes.fromhex(sg)))
    check(f"Ed25519 RFC 8032 {name} wrong msg rejected", not C.ed25519_verify_strict(bytes.fromhex(pk), bytes.fromhex(msg) + b"x", bytes.fromhex(sg)))
    bad = bytearray(bytes.fromhex(sg))
    bad[32] ^= 1
    check(f"Ed25519 RFC 8032 {name} flipped S rejected", not C.ed25519_verify_strict(bytes.fromhex(pk), bytes.fromhex(msg), bytes(bad)))
# identity public key and S >= L are rejected by the strict profile
check("Ed25519 identity pk rejected", not C.ed25519_pubkey_ok(bytes.fromhex("01" + "00" * 31)))

# ---------------------------------------------------------------- P-256 RFC 6979 A.2.5
x = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
Q = C._mul(x, C.G2, C.P2, C.A2)
check("P-256 RFC 6979 A.2.5 Ux", Q[0] == 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6)
check("P-256 RFC 6979 A.2.5 Uy", Q[1] == 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
h = hashlib.sha256(b"sample").digest()
k = 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60
r = C._mul(k, C.G2, C.P2, C.A2)[0] % C.N2
s = pow(k, -1, C.N2) * (int.from_bytes(h, "big") + x * r) % C.N2
check("P-256 RFC 6979 A.2.5 r", r == 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716)
check("P-256 RFC 6979 A.2.5 s", s == 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)
pk33 = bytes([2 + (Q[1] & 1)]) + Q[0].to_bytes(32, "big")
sig_hi = r.to_bytes(32, "big") + s.to_bytes(32, "big")
sig_lo = r.to_bytes(32, "big") + (C.N2 - s).to_bytes(32, "big")
check("P-256 low-S normalised signature verifies (pre-hashed e)", C.p256_verify_prehashed(pk33, h, sig_lo))
check("P-256 high-S signature rejected by strict low-S profile", not C.p256_verify_prehashed(pk33, h, sig_hi))
check("P-256 high-S signature is mathematically valid when low-S is waived", C.p256_verify_prehashed(pk33, h, sig_hi, low_s=False))
check("P-256 wrong digest rejected", not C.p256_verify_prehashed(pk33, hashlib.sha256(b"test").digest(), sig_lo))

# ---------------------------------------------------------------- SSHSIG with stock OpenSSH
with tempfile.TemporaryDirectory() as td:
    key = os.path.join(td, "k")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "selftest", "-f", key], check=True)
    digest = hashlib.sha256(b"hcrypto selftest digest").digest()
    msg = os.path.join(td, "m.bin")
    open(msg, "wb").write(digest)
    for ns, expect in (("seallink-v1", True), ("other-ns", False)):
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", ns, "-f", key, msg], check=True, capture_output=True)
        arm = open(msg + ".sig").read()
        os.remove(msg + ".sig")
        blob = base64.b64decode("".join(l for l in arm.splitlines() if not l.startswith("-----")))
        # PROTOCOL.sshsig: MAGIC(6) || uint32 version || string pubkey || string ns || string reserved || string hash || string sig
        i = 6 + 4

        def rd(b, i):
            n = int.from_bytes(b[i:i + 4], "big")
            return b[i + 4:i + 4 + n], i + 4 + n
        pkblob, i = rd(blob, i)
        nsb, i = rd(blob, i)
        _, i = rd(blob, i)
        halg, i = rd(blob, i)
        sigblob, i = rd(blob, i)
        _, j = rd(pkblob, 0)
        pk32, _ = rd(pkblob, j)
        _, j = rd(sigblob, 0)
        raw, _ = rd(sigblob, j)
        pre = C.sshsig_preimage(digest)
        check(f"SSHSIG preimage length 103", len(pre) == 103)
        ok = C.ed25519_verify_strict(pk32, pre, raw)
        check(f"SSHSIG ssh-keygen -n {ns} {'verifies' if expect else 'rejected'} under seallink-v1 preimage (hash {halg.decode()})", ok == expect)

print("SELFTEST:", "PASS" if not fails else "FAIL " + repr(fails))
sys.exit(0 if not fails else 1)

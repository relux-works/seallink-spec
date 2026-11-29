#!/usr/bin/env python3
"""
VERIFICATION HARNESS (no exploit found) — 4 Core MTI signature algorithms + x25519 (SPEC-01 §4.1).

Adversarial checks against tools/seallink_ref.py:
  * published known-answer vectors (BIP-340 #0, RFC 8032 TEST 1, RFC 6979 A.2.5) reproduced bit-exactly;
  * bip340     : non-curve / out-of-range keys, r >= p, s >= n, negated s, odd-Y R, case malleability;
  * p256       : high-S refusal, r/s range, off-curve / x >= p keys, DER -> raw low-S normaliser
                 (negative, non-minimal, long-form, trailing bytes, zero, >= n);
  * ed25519    : all 8 small-order points as A and as R, non-canonical y / sign-bit encodings,
                 S >= L, cofactorless equation with a mixed-order key and with torsion-shifted R;
  * ssh-ed25519: exact 103-byte PROTOCOL.sshsig preimage and BOTH directions of interop with the
                 system `ssh-keygen -Y sign|check-novalidate -n seallink-v1` (skipped if absent);
  * cross-algorithm separation for a key reused under ed25519 / ssh-ed25519 / fido2-eddsa and
    p256 / fido2-es256;
  * x25519     : bit 255, u >= p, and every canonical low-order u (confirmed by a Montgomery ladder).

Exit code 0 == every expectation holds (VERIFIED — NO EXPLOIT FOUND).
"""

from __future__ import annotations

import base64
import hashlib
import os
import random
import shutil
import struct
import subprocess
import tempfile

from _common import Report, sl

R = Report("HARNESS  Core MTI signature algorithms + x25519 (bip340, p256, ed25519, ssh-ed25519)")

# ------------------------------------------------------------------------------------------------ KATs
R.section("Known-answer vectors")
sk3 = (3).to_bytes(32, "big")
R.check("BIP-340 test vector 0 (pk)", sl.xonly_pubkey(sk3).upper() == "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
R.check("BIP-340 test vector 0 (sig)", sl.schnorr_sign(bytes(32), sk3, bytes(32)).upper()
        == "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
R.check("RFC 8032 TEST 1 (pk)", sl.ed25519_pubkey(seed1) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
R.check("RFC 8032 TEST 1 (sig)", sl.ed25519_sign(b"", seed1)
        == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
x6979 = bytes.fromhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721")
d6979 = hashlib.sha256(b"sample").digest()
R.check("RFC 6979 A.2.5 nonce k", f"{sl._rfc6979_k_p256(x6979, d6979):064X}" == "A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60")
r_exp = "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
s_exp = int("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8", 16)
sig6979 = sl.p256_sign_low_s(d6979, x6979)
R.check("RFC 6979 A.2.5 (r, low-S s)", sig6979.upper() == r_exp + f"{sl._P256_N - s_exp:064X}")
pk6979 = sl.p256_compressed_pubkey(x6979)
R.check("RFC 6979 A.2.5 public key X", pk6979[2:].upper() == "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6")

# ---------------------------------------------------------------------------------------------- bip340
R.section("bip340 (BIP-340 Schnorr) edge cases")
sk = sl.deterministic_privkey("audit:bip340")
pk = sl.xonly_pubkey(sk)
m = sl.sha256(b"audit-msg")
sg = sl.schnorr_sign(m, sk)
r_i, s_i = int(sg[:64], 16), int(sg[64:], 16)
R.check("valid signature verifies", sl.schnorr_verify(m, pk, sg))
R.check("negated s refused", not sl.schnorr_verify(m, pk, sg[:64] + f"{sl._N - s_i:064x}"))
R.check("s = n refused", not sl.schnorr_verify(m, pk, sg[:64] + f"{sl._N:064x}"))
R.check("s = 2^256-1 refused", not sl.schnorr_verify(m, pk, sg[:64] + "ff" * 32))
R.check("r = p refused", not sl.schnorr_verify(m, pk, f"{sl._P:064x}" + sg[64:]))
R.check("r not an x-coordinate refused", not sl.schnorr_verify(m, pk, "eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34" + sg[64:]))
R.check("upper-case hex refused (single encoding)", not sl.schnorr_verify(m, pk, sg.upper()) and not sl.schnorr_verify(m, pk.upper(), sg))
R.check("wrong message refused", not sl.schnorr_verify(sl.sha256(b"other"), pk, sg))
R.check("pubkey not on curve refused", not sl.is_valid_xonly_pubkey("eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34"))
R.check("pubkey = p / 0 / >= p refused", not sl.is_valid_xonly_pubkey(f"{sl._P:064x}") and not sl.is_valid_xonly_pubkey("00" * 32)
        and not sl.is_valid_xonly_pubkey("ff" * 32))
# R with odd Y: build s for k such that R has odd Y WITHOUT negating k -> must fail
d0 = int.from_bytes(sk, "big")
P_pt = sl._point_mul(sl._G, d0)
d_even = d0 if P_pt[1] % 2 == 0 else sl._N - d0
k = 1
while sl._point_mul(sl._G, k)[1] % 2 == 0:
    k += 1
Rpt = sl._point_mul(sl._G, k)
rx = Rpt[0].to_bytes(32, "big")
e = int.from_bytes(sl.tagged_hash("BIP0340/challenge", rx + bytes.fromhex(pk) + m), "big") % sl._N
bad = rx.hex() + f"{(k + e * d_even) % sl._N:064x}"
R.check("signature whose R has odd Y refused", not sl.schnorr_verify(m, pk, bad))

# ------------------------------------------------------------------------------------------------ p256
R.section("p256 (raw r||s, strict low-S) edge cases")
psk = sl.deterministic_p256_privkey("audit:p256")
ppk = sl.p256_compressed_pubkey(psk)
psg = sl.p256_sign_low_s(m, psk)
pr, ps = int(psg[:64], 16), int(psg[64:], 16)
R.check("valid low-S signature verifies", sl.p256_verify_low_s(m, ppk, psg))
R.check("high-S twin (r, n-s) refused", not sl.p256_verify_low_s(m, ppk, psg[:64] + f"{sl._P256_N - ps:064x}"))
R.check("RFC 6979 original high-S signature refused", not sl.p256_verify_low_s(d6979, pk6979, r_exp.lower() + f"{s_exp:064x}"))
R.check("r = 0 / s = 0 refused", not sl.p256_verify_low_s(m, ppk, "00" * 32 + psg[64:]) and not sl.p256_verify_low_s(m, ppk, psg[:64] + "00" * 32))
R.check("r = n refused", not sl.p256_verify_low_s(m, ppk, f"{sl._P256_N:064x}" + psg[64:]))
R.check("r + n alias refused (when representable)", pr + sl._P256_N >= 2 ** 256 or not sl.p256_verify_low_s(m, ppk, f"{pr + sl._P256_N:064x}" + psg[64:]))
R.check("key with x >= p refused", not sl.is_valid_p256_compressed_pubkey("02" + f"{sl._P256_P:064x}"))
off = next(x for x in range(2, 100) if sl._p256_decompress("02" + f"{x:064x}") is None)
R.check("off-curve x refused", not sl.is_valid_p256_compressed_pubkey("02" + f"{off:064x}"))
R.check("uncompressed / hybrid prefixes refused", not sl.is_valid_p256_compressed_pubkey("04" + ppk[2:]) and not sl.is_valid_p256_compressed_pubkey("06" + ppk[2:]))
R.check("wrong parity prefix does not verify", not sl.p256_verify_low_s(m, ("03" if ppk[:2] == "02" else "02") + ppk[2:], psg))


def der(r: int, s: int) -> bytes:
    def i(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(b)]) + b
    body = i(r) + i(s)
    return b"\x30" + bytes([len(body)]) + body


hi_s = sl._P256_N - ps
R.check("DER(high-S) normalises to the canonical low-S wire form", sl.p256_der_to_raw_low_s(der(pr, hi_s)) == psg)
R.check("DER(low-S) is preserved", sl.p256_der_to_raw_low_s(der(pr, ps)) == psg)


def der_fails(b: bytes) -> bool:
    try:
        sl.p256_der_to_raw_low_s(b)
        return False
    except ValueError:
        return True


good = der(pr, ps)
R.check("DER with trailing byte refused", der_fails(good + b"\x00"))
R.check("DER with wrong outer length refused", der_fails(good[:1] + bytes([good[1] + 1]) + good[2:]))
R.check("DER long-form length (0x81) refused", der_fails(b"\x30\x81" + bytes([len(good) - 2]) + good[2:]))
R.check("DER non-minimal INTEGER (extra 0x00) refused", der_fails(b"\x30" + bytes([len(good) - 2 + 1]) + b"\x02" + bytes([good[3] + 1]) + b"\x00" + good[4:]))
neg = b"\x02\x01\x80" + b"\x02\x01\x01"
R.check("DER negative INTEGER refused", der_fails(b"\x30" + bytes([len(neg)]) + neg))
R.check("DER r = 0 refused", der_fails(b"\x30\x06\x02\x01\x00\x02\x01\x01"))
R.check("DER r >= n refused", der_fails(der(sl._P256_N, ps)))

# --------------------------------------------------------------------------------------------- ed25519
R.section("ed25519 (strict non-small-order cofactorless profile) edge cases")
P, L = sl._ED_P, sl._ED_L
SMALL = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]
R.check("the 8 canonical small-order encodings decode and are all refused as public keys",
        all(sl._ed_decode_point(bytes.fromhex(c)) is not None and not sl.is_valid_ed25519_pubkey(c) for c in SMALL))
NONCANON = [
    "0100000000000000000000000000000000000000000000000000000000000080",  # y = 1, x = 0, sign bit set
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",  # y = p-1, x = 0, sign bit set
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # y = p
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # y = p+1
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # y = 2^255-1
]
R.check("non-canonical encodings (y >= p, sign bit on x = 0) refused", all(not sl.is_valid_ed25519_pubkey(c) for c in NONCANON))
eseed = sl.deterministic_ed25519_seed("audit:ed25519")
A = sl.ed25519_pubkey(eseed)
msg = sl.sha256(b"audit-ed")
esg = sl.ed25519_sign(msg, eseed)
S = int.from_bytes(bytes.fromhex(esg[64:]), "little")
R.check("valid signature verifies", sl.ed25519_verify(msg, A, esg))
R.check("S + L refused (S malleability)", not sl.ed25519_verify(msg, A, esg[:64] + (S + L).to_bytes(32, "little").hex()))
R.check("small-order R refused for every small-order point", all(not sl.ed25519_verify(msg, A, c + esg[64:]) for c in SMALL))
R.check("small-order A refused even with S = 0, R = small (classic universal forgery)",
        all(not sl.ed25519_verify(msg, a, r + "00" * 32) for a in SMALL for r in SMALL))
R.check("non-canonical R refused", all(not sl.ed25519_verify(msg, A, c + esg[64:]) for c in NONCANON))
# torsion-shifted R / A: cofactored verifiers would accept, the strict cofactorless equation must not
T8 = sl._ed_decode_point(bytes.fromhex(SMALL[4]))
A_pt = sl._ed_decode_point(bytes.fromhex(A))
R_pt = sl._ed_decode_point(bytes.fromhex(esg[:64]))
R_shift = sl._ed_encode_point(sl._ed_add(R_pt, T8)).hex()
R.check("R + T8 with unchanged S refused (no cofactored acceptance)", not sl.ed25519_verify(msg, A, R_shift + esg[64:]))
A_mixed = sl._ed_encode_point(sl._ed_add(A_pt, T8)).hex()
R.check("mixed-order key A+T8 is a syntactically valid key (spec only bans the 8 small-order points)", sl.is_valid_ed25519_pubkey(A_mixed))
R.check("signature for A does not verify under A+T8", not sl.ed25519_verify(msg, A_mixed, esg))
# holder of a mixed-order key can sign, but only by grinding; nobody else gains anything
h = hashlib.sha512(eseed).digest()
a_sc = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
found = None
for ctr in range(2000):
    r_sc = int.from_bytes(hashlib.sha512(b"grind" + ctr.to_bytes(4, "big")).digest(), "little") % L
    for t_idx in range(8):
        T = sl._ed_decode_point(bytes.fromhex(SMALL[t_idx]))
        Rb = sl._ed_encode_point(sl._ed_add(sl._ed_mul(sl._ED_B, r_sc), T))
        kk = int.from_bytes(hashlib.sha512(Rb + bytes.fromhex(A_mixed) + msg).digest(), "little") % L
        cand = Rb.hex() + ((r_sc + kk * a_sc) % L).to_bytes(32, "little").hex()
        if sl.ed25519_verify(msg, A_mixed, cand):
            found = cand
            break
    if found:
        break
R.check("mixed-order key: only its own holder can produce a (ground) valid signature", found is not None)
R.check("... and that signature is not valid for the prime-order twin key", found is not None and not sl.ed25519_verify(msg, A, found))

# ----------------------------------------------------------------------------------------- ssh-ed25519
R.section("ssh-ed25519 (OpenSSH PROTOCOL.sshsig, namespace 'seallink-v1')")
digest = sl.signing_digest({"type": "seallink-statement/1", "audit": "sshsig-interop"})
pre = sl.sshsig_preimage(digest)
R.check("preimage is exactly 103 bytes with the documented layout", len(pre) == 103 and pre
        == b"SSHSIG" + struct.pack(">I", 11) + b"seallink-v1" + struct.pack(">I", 0) + struct.pack(">I", 6) + b"sha512"
        + struct.pack(">I", 64) + hashlib.sha512(digest).digest())
ssg = sl.ssh_ed25519_sign(digest, eseed)
R.check("ssh-ed25519 signature verifies", sl.ssh_ed25519_verify(digest, A, ssg))
R.check("ssh-ed25519 signature is NOT a valid plain ed25519 signature over digest", not sl.ed25519_verify(digest, A, ssg))
R.check("plain ed25519 signature over digest is NOT a valid ssh-ed25519 signature", not sl.ssh_ed25519_verify(digest, A, sl.ed25519_sign(digest, eseed)))


def _rd(b: bytes, off: int) -> tuple[bytes, int]:
    n = struct.unpack(">I", b[off:off + 4])[0]
    return b[off + 4:off + 4 + n], off + 4 + n


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


if shutil.which("ssh-keygen") is None:
    R.info("ssh-keygen not found on PATH — real-OpenSSH interop checks SKIPPED")
else:
    tmp = tempfile.mkdtemp(prefix="seallink-sshsig-")
    try:
        key = os.path.join(tmp, "k")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "audit", "-f", key], check=True)
        blob = base64.b64decode(open(key + ".pub").read().split()[1])
        _, o = _rd(blob, 0)
        raw_pk, _ = _rd(blob, o)
        msg_path = os.path.join(tmp, "digest.bin")
        with open(msg_path, "wb") as fh:
            fh.write(digest)

        def real_sig(namespace: str) -> bytes:
            if os.path.exists(msg_path + ".sig"):
                os.remove(msg_path + ".sig")
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-n", namespace, "-f", key, msg_path], check=True, capture_output=True)
            body = base64.b64decode("".join(ln for ln in open(msg_path + ".sig").read().splitlines() if not ln.startswith("-----")))
            assert body[:6] == b"SSHSIG"
            off = 10
            fields = []
            for _ in range(5):
                f, off = _rd(body, off)
                fields.append(f)
            _, o2 = _rd(fields[4], 0)
            sig, _ = _rd(fields[4], o2)
            assert fields[1] == namespace.encode() and fields[2] == b"" and fields[3] == b"sha512" and len(sig) == 64
            return sig

        ver = subprocess.run(["ssh", "-V"], capture_output=True, text=True).stderr.strip()
        R.info(f"system OpenSSH: {ver}")
        sig_ok = real_sig("seallink-v1")
        R.check("real `ssh-keygen -Y sign -n seallink-v1` signature verifies in the reference", sl.ssh_ed25519_verify(digest, raw_pk.hex(), sig_ok.hex()))
        R.check("real signature under another namespace ('file') is refused", not sl.ssh_ed25519_verify(digest, raw_pk.hex(), real_sig("file").hex()))
        R.check("real ssh signature is refused as plain ed25519", not sl.ed25519_verify(digest, raw_pk.hex(), sig_ok.hex()))
        out_blob = (b"SSHSIG" + struct.pack(">I", 1) + _s(_s(b"ssh-ed25519") + _s(bytes.fromhex(A))) + _s(b"seallink-v1") + _s(b"")
                    + _s(b"sha512") + _s(_s(b"ssh-ed25519") + _s(bytes.fromhex(ssg))))
        b64 = base64.b64encode(out_blob).decode()
        sig_path = os.path.join(tmp, "ref.sig")
        with open(sig_path, "w") as fh:
            fh.write("-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)) + "\n-----END SSH SIGNATURE-----\n")
        with open(msg_path, "rb") as fh:
            chk = subprocess.run(["ssh-keygen", "-Y", "check-novalidate", "-n", "seallink-v1", "-s", sig_path], stdin=fh, capture_output=True, text=True)
        R.check("reference-produced signature is accepted by real `ssh-keygen -Y check-novalidate`", chk.returncode == 0, (chk.stdout + chk.stderr).strip()[:60])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

# -------------------------------------------------------------------------- cross-algorithm separation
R.section("One key under several algorithm labels: signatures never transfer between labels")
rp = "example.org"
ad = sl.fido2_make_authenticator_data(rp, flags=0x05)
cd = sl.fido2_make_client_data(digest, f"https://{rp}")
f_ed = sl.ed25519_sign(ad + sl.sha256(cd), eseed)
R.check("fido2-eddsa assertion verifies as fido2-eddsa", sl.fido2_verify_entry("fido2-eddsa", digest, A, f_ed, ad.hex(), cd.hex(), rp)[0])
R.check("fido2-eddsa signature refused as ed25519 / ssh-ed25519", not sl.ed25519_verify(digest, A, f_ed) and not sl.ssh_ed25519_verify(digest, A, f_ed))
R.check("ed25519 / ssh-ed25519 signatures refused as fido2-eddsa",
        not sl.fido2_verify_entry("fido2-eddsa", digest, A, sl.ed25519_sign(digest, eseed), ad.hex(), cd.hex(), rp)[0]
        and not sl.fido2_verify_entry("fido2-eddsa", digest, A, ssg, ad.hex(), cd.hex(), rp)[0])
f_p = sl.p256_sign_low_s(sl.sha256(ad + sl.sha256(cd)), psk)
R.check("fido2-es256 signature refused as raw p256 over digest", not sl.p256_verify_low_s(digest, ppk, f_p))
R.check("raw p256 signature over digest refused as fido2-es256",
        not sl.fido2_verify_entry("fido2-es256", digest, ppk, sl.p256_sign_low_s(digest, psk), ad.hex(), cd.hex(), rp)[0])
env_ed = sl.sign_envelope({"type": "seallink-statement/1", "x": "1"}, [eseed], alg="ed25519")
relabel = {"payload": env_ed["payload"], "signatures": {"policy": {**env_ed["signatures"]["policy"], "alg": "ssh-ed25519"}, "sigs": env_ed["signatures"]["sigs"]}}
R.check("relabelling policy.alg ed25519 -> ssh-ed25519 invalidates the envelope", sl.verify_envelope_signatures(relabel) == (False, "WIRE_SIGNATURE"))
R.check("device algorithms refused on non-device object types (WIRE_MEMBER)",
        sl.verify_envelope_signatures(sl.sign_envelope({"type": "seallink-grant/1", "x": "1"}, [eseed], alg="ed25519")) == (False, "WIRE_MEMBER"))
R.check('explicit "alg":"bip340" refused (single canonical encoding)', sl.verify_signature_set(
    digest, {"policy": {"alg": "bip340", "m": 1, "pks": [pk]}, "sigs": [{"pk": pk, "sig": sl.schnorr_sign(digest, sk)}]}) == (False, "WIRE_MEMBER"))

# ------------------------------------------------------------------------------------------- x25519
R.section("x25519 key validation (canonical encoding + low-order rejection)")


def x25519(kb: bytes, u: int) -> int:
    kba = bytearray(kb)
    kba[0] &= 248
    kba[31] &= 127
    kba[31] |= 64
    kk = int.from_bytes(kba, "little")
    x1 = u % P
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a_ = (x2 + z2) % P
        aa = a_ * a_ % P
        b_ = (x2 - z2) % P
        bb = b_ * b_ % P
        e_ = (aa - bb) % P
        c_ = (x3 + z3) % P
        d_ = (x3 - z3) % P
        da = d_ * a_ % P
        cb = c_ * b_ % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e_ * (aa + 121665 * e_) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P)) % P


kb = hashlib.sha256(b"audit-x25519").digest()
R.check("RFC 7748 §6.1 sanity: ladder(9) is non-zero and 9 is accepted", x25519(kb, 9) != 0 and sl.is_valid_x25519_pubkey((9).to_bytes(32, "little").hex()))
low = sorted(sl._X25519_LOW_ORDER_U)
R.check("every blacklisted u really yields the all-zero shared secret", all(x25519(kb, u) == 0 for u in low))
R.check("every blacklisted u is refused", all(not sl.is_valid_x25519_pubkey(u.to_bytes(32, "little").hex()) for u in low))
noncanon_u = [P, P + 1, P + low[2], P + low[3] if P + low[3] < 2 ** 256 else P, 2 * P - 1, 2 * P, 2 * P + 1, (1 << 255) | 9, (1 << 255)]
R.check("non-canonical u (u >= p or bit 255 set, incl. the 7 non-canonical low-order aliases) refused",
        all(not sl.is_valid_x25519_pubkey((u % 2 ** 256).to_bytes(32, "little").hex()) for u in noncanon_u))
rnd = random.Random(20261130)
sample = list(range(2, 602)) + [rnd.randrange(P) for _ in range(200)]
R.check("no other canonical u in an 800-point sample yields an all-zero secret", all(x25519(kb, u) != 0 for u in sample if u not in sl._X25519_LOW_ORDER_U))
R.check("control: u = 10 ('0a' + 31 zero bytes) accepted", sl.is_valid_x25519_pubkey("0a" + "00" * 31))
R.check("upper-case hex and wrong-length encodings refused",
        not sl.is_valid_x25519_pubkey("0A" + "00" * 31) and not sl.is_valid_x25519_pubkey("0a" + "00" * 30)
        and not sl.is_valid_x25519_pubkey("0a" + "00" * 32))

R.finish(
    "VERIFIED — NO EXPLOIT FOUND in bip340 / p256 / ed25519 / ssh-ed25519 / x25519 primitives.",
    "UNEXPECTED — at least one primitive expectation failed (inspect the unchecked lines above).",
)

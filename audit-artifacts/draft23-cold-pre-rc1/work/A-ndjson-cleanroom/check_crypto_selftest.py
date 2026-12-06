#!/usr/bin/env python3
"""Self-test of the pure-Python primitives against published test vectors (BIP-340 test vectors 0/1/6, RFC 8032 §7.1
tests 1/2, RFC 6979 A.2.5 P-256/SHA-256 'sample' nonce), plus discrimination checks on the draft.23 signature negatives
(each refuses for the reason its id names, not an earlier/unrelated rule)."""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cl23_ec as EC  # noqa: E402
import cl23_fido as F  # noqa: E402
import cl23_wire as W  # noqa: E402

CHECKS = []


def chk(name, cond):
    CHECKS.append((name, bool(cond)))


def main():
    chk("BIP-340 vector 0 valid", EC.bip340_verify("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", bytes(32),
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"))
    chk("BIP-340 vector 1 valid", EC.bip340_verify("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        bytes.fromhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"),
        "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a"))
    chk("BIP-340 vector 6 invalid (odd R.y)", not EC.bip340_verify("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        bytes.fromhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"),
        "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975563cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2"))
    chk("RFC 8032 test 1", EC.ed25519_verify("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", b"",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"))
    chk("RFC 8032 test 2", EC.ed25519_verify("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", bytes.fromhex("72"),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"))
    n = EC.P256.n
    d = 0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721
    Q = EC.P256.mul(d, EC.P256.G)
    pk = ("03" if Q[1] & 1 else "02") + "%064x" % Q[0]
    z = hashlib.sha256(b"sample").digest()
    k = 0xa6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60
    r = EC.P256.mul(k, EC.P256.G)[0] % n
    s = pow(k, -1, n) * (int.from_bytes(z, "big") + r * d) % n
    chk("RFC 6979 A.2.5 P-256 'sample' r", "%064x" % r == "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
    s_low = min(s, n - s)
    chk("P-256 low-S verifies, high-S rejected", EC.p256_verify(pk, z, "%064x%064x" % (r, s_low)) and not EC.p256_verify(pk, z, "%064x%064x" % (r, n - s_low)))
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    neg = {it["id"]: it for it in w["three_hashes_and_signatureset"]["negative_signaturesets"]}

    def dig(o):
        return W.htag(o["payload"]["type"], W.jcs_bytes(o["payload"]))
    o = neg["sigset-p256-high-s"]["object"]
    sg = o["signatures"]["sigs"][0]
    chk("sigset-p256-high-s: s > n/2 and the signature is otherwise valid (only low-S rule refuses)",
        int(sg["sig"][64:], 16) > n // 2 and EC.p256_verify(sg["pk"], dig(o), sg["sig"], low_s=False))
    o = neg["sigset-p256-tampered-sig"]["object"]
    sg = o["signatures"]["sigs"][0]
    rr, ss = int(sg["sig"][:64], 16), int(sg["sig"][64:], 16)
    chk("sigset-p256-tampered-sig: well-formed (1<=r<n, 1<=s<=n/2, valid pk) and fails only the equation",
        1 <= rr < n and 1 <= ss <= n // 2 and EC.p256_valid_pk(sg["pk"]) and not EC.p256_verify(sg["pk"], dig(o), sg["sig"]))
    o = neg["sigset-ssh-ed25519-tampered-sig"]["object"]
    sg = o["signatures"]["sigs"][0]
    why = []
    EC.ed25519_verify(sg["pk"], EC.sshsig_preimage(dig(o)), sg["sig"], why)
    chk("sigset-ssh-ed25519-tampered-sig: fails only the cofactorless equation", why == ["equation"])
    o = neg["sigset-ed25519-tampered-sig"]["object"]
    sg = o["signatures"]["sigs"][0]
    why = []
    EC.ed25519_verify(sg["pk"], dig(o), sg["sig"], why)
    print("INFO sigset-ed25519-tampered-sig (draft.22 vector) refuses at R decoding, not at the equation: %s "
          "(the raw-ed25519 equation is exercised by ed25519_speccheck#ed25519-wrong-msg instead)" % why)
    for nid in ("sigset-fido2-es256-tampered-sig", "sigset-fido2-eddsa-tampered-sig"):
        o = neg[nid]["object"]
        pol = o["signatures"]["policy"]
        sg = o["signatures"]["sigs"][0]
        ok, why = F.fido2_verify(pol["alg"], sg["pk"], pol["rp_id"], dig(o), sg["authenticator_data_hex"], sg["client_data_hex"], sg["sig"])
        chk("%s: authData/clientData/origin pass, fails only the signature" % nid, (not ok) and why == "signature")
    for name, ok in CHECKS:
        print("%-4s %s" % ("OK" if ok else "FAIL", name))
    bad = [c for c in CHECKS if not c[1]]
    print("crypto self-test + negative discrimination: %d/%d" % (len(CHECKS) - len(bad), len(CHECKS)))
    sys.exit(0 if not bad else 1)


if __name__ == "__main__":
    main()

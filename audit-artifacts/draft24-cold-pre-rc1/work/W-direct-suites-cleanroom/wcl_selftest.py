#!/usr/bin/env python3
"""Self-test of the slice-W clean-room libraries before they are used as an oracle.

1. Crypto known answers: BIP-340 vectors 0/1/6, RFC 8032 §7.1 tests 1/2, RFC 6979 A.2.5 P-256 'sample' r, low-S.
2. wcl_wire reproduces every jcs_positive / jcs_negative / jcs_html_escaping_goldens item (old and new).
3. wcl_fido reproduces every fido2_wire_checks expected_valid (old and new) with the documented item inputs.
Run from the repo root:  venv/bin/python -P -s audit-artifacts/.../W-direct-suites-cleanroom/wcl_selftest.py
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import wcl_ec as EC  # noqa: E402
import wcl_fido as F  # noqa: E402
import wcl_wire as W  # noqa: E402

RES = []


def chk(name, cond, detail=""):
    RES.append((name, bool(cond), detail))


def main():
    chk("BIP-340 v0", EC.bip340_verify("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", bytes(32),
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"))
    chk("BIP-340 v1", EC.bip340_verify("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
        bytes.fromhex("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89"),
        "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a"))
    chk("BIP-340 v6 invalid", not EC.bip340_verify("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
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
    chk("RFC 6979 A.2.5 r", "%064x" % r == "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
    sl = min(s, n - s)
    chk("P-256 low-S ok / high-S refused", EC.p256_verify(pk, z, "%064x%064x" % (r, sl))
        and not EC.p256_verify(pk, z, "%064x%064x" % (r, n - sl)))

    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    for it in w["jcs_positive"]:
        try:
            W.parse_strict(it["input_utf8"].encode("utf-8"))
            chk("jcs_positive#" + it["id"], True)
        except W.Refuse as e:
            chk("jcs_positive#" + it["id"], False, e.code + " " + e.why)
    for it in w["jcs_html_escaping_goldens"]:
        raw = it["canonical_jcs"].encode("utf-8")
        try:
            W.parse_strict(raw)
            chk("jcs_html#" + it["id"], W.jcs_bytes(it["object"]) == raw
                and hashlib.sha256(raw).hexdigest() in (it["object_id"], it["content_addr"]))
        except W.Refuse as e:
            chk("jcs_html#" + it["id"], False, e.code)
    for it in w["jcs_negative"]:
        got = None
        try:
            W.parse_strict(bytes.fromhex(it["input_hex"]))
        except W.Refuse as e:
            got = e.code
        chk("jcs_negative#" + it["id"], got == it["expected_refusal"], "got %s want %s" % (got, it["expected_refusal"]))
    for it in w["fido2_wire_checks"]:
        try:
            ok, why = F.verify(it["alg"], it["pubkey_hex"], it["rp_id"], bytes.fromhex(it["digest_hex"]),
                               it["authenticator_data_hex"], it["client_data_hex"], it["sig_hex"],
                               expected_hosts=it.get("expected_hosts"), allowed_origins=it.get("allowed_origins", ()))
        except F.ConfigError as e:
            ok, why = False, "init: %s" % e
        chk("fido2_wire_checks#" + it["id"], ok == it["expected_valid"], why)
    bad = [x for x in RES if not x[1]]
    for name, ok, det in RES:
        print("%-4s %-70s %s" % ("ok" if ok else "FAIL", name, det))
    print("SELFTEST: %d/%d pass" % (len(RES) - len(bad), len(RES)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())

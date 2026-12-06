#!/usr/bin/env python3
"""Evidence for the regression of prior H-3/H-4 (slice H-01/H-02): prove, check by check, that the new draft.23
negative vectors isolate exactly one rule.
  * fido2_wire_checks: clientdata-wrong-challenge-refuse, authdata-wrong-rpid-hash-refuse, clientdata-wrong-type-refuse,
    clientdata-nonfinite-number-refuse, clientdata-unicode-nonchar-refuse, cbor-tag2-bignum-noncanonical-refuse:
    every SPEC-01 §4.1 check except the targeted one passes and the signature verifies over
    authenticatorData || SHA256(clientDataJSON);
  * negative_signaturesets sigset-{tampered-sig (bip340), p256-tampered-sig, ssh-ed25519-tampered-sig,
    ssh-ed25519-wrong-namespace, fido2-es256-tampered-sig, fido2-eddsa-tampered-sig} and ed25519_speccheck
    ed25519-wrong-msg: every encoding rule passes (r < p / s < n; 1 <= r,s < n & low-S; canonical non-small-order R,
    S < L; WebAuthn rules) and only the equation fails; sigset-ssh-ed25519-wrong-namespace verifies under namespace
    'wrong-ns' (namespace search) -- a genuine SSHSIG by the same key over the same digest under another namespace.
Exit 0 iff every listed vector is isolated."""
import base64
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, jcs_bytes, h_tag
import sigcheck as SC
import hcrypto as C

V = json.load(open(rp("vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
ok_all = True
FW = {x["id"]: x for x in V["fido2_wire_checks"]}
for vid, rule in (("clientdata-wrong-challenge-refuse", "challenge"), ("authdata-wrong-rpid-hash-refuse", "rpIdHash"),
                  ("clientdata-wrong-type-refuse", "type"), ("clientdata-nonfinite-number-refuse", "ij-nonfinite"),
                  ("clientdata-unicode-nonchar-refuse", "ij-nonchar"), ("cbor-tag2-bignum-noncanonical-refuse", "cbor-bignum"),
                  ("cbor-indefinite-map-refuse", "cbor-indef")):
    x = FW[vid]
    ent = {"authenticator_data_hex": x["authenticator_data_hex"], "client_data_hex": x["client_data_hex"]}
    a = (x["alg"], x["pubkey_hex"], x["sig_hex"], bytes.fromhex(x["digest_hex"]), ent, x["rp_id"])
    full = SC.classify(*a, expected_hosts=x.get("expected_hosts"))
    iso = SC.classify(*a, expected_hosts=x.get("expected_hosts"), skip=frozenset({rule}))
    ad, cdj = bytes.fromhex(x["authenticator_data_hex"]), bytes.fromhex(x["client_data_hex"])
    msg = ad + hashlib.sha256(cdj).digest()
    sig_ok = (C.ed25519_verify_strict(bytes.fromhex(x["pubkey_hex"]), msg, bytes.fromhex(x["sig_hex"])) if x["alg"] == "fido2-eddsa"
              else C.p256_verify_prehashed(bytes.fromhex(x["pubkey_hex"]), hashlib.sha256(msg).digest(), bytes.fromhex(x["sig_hex"])))
    extra = ""
    if rule == "challenge":
        cd = json.loads(cdj)
        extra = f" challenge={cd['challenge']!r} vs b64url(digest)={SC.b64u(bytes.fromhex(x['digest_hex']))!r}"
    good = full == ("fido", rule) and iso[0] == "valid" and sig_ok and not x["expected_valid"]
    ok_all &= good
    print(f"{'ISOLATED' if good else 'NOT ISOLATED'} fido2_wire_checks#{vid}: full={full} without-{rule}={iso} "
          f"signature over authData||SHA256(cdj) verifies={sig_ok}{extra}")

NS = {x["id"]: x for x in V["three_hashes_and_signatureset"]["negative_signaturesets"]}
for vid in ("sigset-tampered-sig", "sigset-p256-tampered-sig", "sigset-ssh-ed25519-tampered-sig", "sigset-ssh-ed25519-wrong-namespace",
            "sigset-fido2-es256-tampered-sig", "sigset-fido2-eddsa-tampered-sig"):
    o = NS[vid]["object"]
    dg = h_tag(o["payload"]["type"], jcs_bytes(o["payload"]))
    pol = o["signatures"]["policy"]
    alg = pol.get("alg", "bip340")
    res = []
    for s in o["signatures"]["sigs"]:
        full = SC.classify(alg, s["pk"], s["sig"], dg, s, pol.get("rp_id"))
        nomath = SC.classify(alg, s["pk"], s["sig"], dg, s, pol.get("rp_id"), skip=frozenset({"math"}))
        res.append((s["pk"][:8], full, nomath))
    bad = [r for r in res if r[1][0] != "valid"]
    good = len(bad) == 1 and bad[0][1][0] == "math" and bad[0][2][0] == "valid"
    extra = ""
    if vid == "sigset-ssh-ed25519-wrong-namespace":
        s = o["signatures"]["sigs"][0]
        for ns in (b"wrong-ns", b"seallink-v0", b"seallink-v2", b"seallink", b"file", b"git", b"seallink-rc-attestation-v1", b"wrong-namespace",
                   b"seallink-v1-wrong", b"evil", b"other"):
            if C.ed25519_verify_strict(bytes.fromhex(s["pk"]), C.sshsig_preimage(dg, ns), bytes.fromhex(s["sig"])):
                extra = f" (verifies over the SSHSIG preimage with namespace {ns.decode()!r})"
                break
        else:
            extra = " (namespace not among the probed values)"
    ok_all &= good
    print(f"{'ISOLATED' if good else 'NOT ISOLATED'} negative_signaturesets#{vid} [{alg}]: {res}{extra}")
for x in V["ed25519_speccheck"]:
    if x["id"] == "ed25519-wrong-msg":
        st = SC._ed(bytes.fromhex(x["pubkey_hex"]), bytes.fromhex(x["msg_hex"]), bytes.fromhex(x["sig_hex"]), frozenset())
        st2 = SC._ed(bytes.fromhex(x["pubkey_hex"]), bytes.fromhex(x["msg_hex"]), bytes.fromhex(x["sig_hex"]), frozenset({"math"}))
        good = st[0] == "math" and st2[0] == "valid"
        ok_all &= good
        print(f"{'ISOLATED' if good else 'NOT ISOLATED'} ed25519_speccheck#ed25519-wrong-msg [ed25519 primitive]: {st} / without equation {st2}")
print("ALL ISOLATED" if ok_all else "SOME NOT ISOLATED")
sys.exit(0 if ok_all else 1)

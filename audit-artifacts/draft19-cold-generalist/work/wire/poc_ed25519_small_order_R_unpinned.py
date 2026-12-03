#!/usr/bin/env python3
"""
PoC WIRE-10: the strict-Ed25519 rule "canonical NON-SMALL-ORDER R" is pinned by no vector, and it is exactly the
rule on which stock Ed25519 verifiers (RFC 8032 §5.1.7 as written, Go `crypto/ed25519`, BoringSSL, ...) differ
from the SealLink profile - for signatures the key holder can produce at will.

Normative text
--------------
SPEC-01 §4.1 (spec/SPEC-01-wire-and-crypto.md:63): `ed25519` signatures are "64B strict non-small-order
cofactorless PureEdDSA over M = digest: canonical non-small-order R, 0 <= S < L, k = SHA512(R || A || M) mod L,
strict equation [S]B == R + [k]A".  The same primitive backs `ssh-ed25519` (:64) and `fido2-eddsa` (:66).
Reference: tools/seallink_ref.py:1007 rejects small-order A and small-order R.

Gap
---
For any key (seed -> scalar a, A = [a]B) the holder can emit R = identity (01 00..00) and S = k*a mod L with
k = SHA512(R || A || M) mod L.  Then [S]B == R + [k]A holds exactly, S < L, R is canonically encoded - a plain
cofactorless verifier accepts; the SealLink profile must refuse (`WIRE_SIGNATURE`).  The published vectors contain
32 Ed25519-family envelope signatures + 4 `ed25519_speccheck` cases + `ed25519_mixed_order_R_reject`; none has a
small-order R, and `ed25519_mixed_order_R_reject` is rejected by the plain cofactorless verifier as well, so it
does not separate the two behaviours.  An implementation that adds only the (vector-pinned) public-key checks to
a stock Verify passes every vector and still accepts objects the reference refuses.

Scenario
--------
Build the R = identity signature over a real `seallink-owner-command/1` signing digest, wrap it in the envelope,
and show: reference pipeline -> WIRE_SIGNATURE; RFC 8032-style cofactorless verification -> valid.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("repo root not found")


ROOT = _repo_root()
os.environ.setdefault("SEALLINK_ROOT", str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

P, L = sl._ED_P, sl._ED_L


def stock_cofactorless_verify(msg: bytes, pk: bytes, sig: bytes) -> bool:
    """RFC 8032 §5.1.7-style cofactorless verification as implemented by Go crypto/ed25519:
    reject S >= L, compute R' = [S]B - [k]A and compare its canonical encoding with sig[:32].
    (No small-order checks on A or R.)"""
    a_pt = sl._ed_decode_point(pk)
    if a_pt is None:
        return False
    s = int.from_bytes(sig[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + pk + msg).digest(), "little") % L
    neg_a = ((-a_pt[0]) % P, a_pt[1], 1, (-a_pt[0] * a_pt[1]) % P)
    r_calc = sl._ed_add(sl._ed_mul(sl._ED_B, s), sl._ed_mul(neg_a, k))
    return sl._ed_encode_point(r_calc) == sig[:32]


def is_small_order_enc(hex32: str) -> bool:
    try:
        pt = sl._ed_decode_point(bytes.fromhex(hex32))
    except ValueError:
        return False
    return pt is not None and sl._ed_is_small_order(pt)


def main() -> int:
    w = json.loads((ROOT / "vectors" / "wire-jcs-and-hashes.json").read_text(encoding="utf-8"))
    base = w["device_signature_algorithms"]["owner_command_ed25519"]["object"]
    v = sv.Tier1Verifier()
    ok0, _ = v.verify_wire_bytes(sl.jcs_encode(base))

    # our own key so that we know the scalar
    seed = sl.deterministic_ed25519_seed("wire10-device")
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    pk_hex = sl.ed25519_pubkey(seed)
    payload = copy.deepcopy(base["payload"])
    digest = sl.signing_digest(payload)

    honest = sl.ed25519_sign(digest, seed)
    r_id = bytes.fromhex("01" + "00" * 31)                      # identity point (order 1)
    k = int.from_bytes(hashlib.sha512(r_id + bytes.fromhex(pk_hex) + digest).digest(), "little") % L
    crafted = (r_id + ((k * a) % L).to_bytes(32, "little")).hex()

    def env(sig_hex: str) -> dict:
        return {"payload": payload, "signatures": {"policy": {"alg": "ed25519", "m": 1, "pks": [pk_hex]}, "sigs": [{"pk": pk_hex, "sig": sig_hex}]}}

    res = {}
    for label, sig in (("honest signature", honest), ("crafted R=identity, S=k*a", crafted)):
        okw, rw = v.verify_wire_bytes(sl.jcs_encode(env(sig)))
        res[label] = ("OK" if okw else rw, stock_cofactorless_verify(digest, bytes.fromhex(pk_hex), bytes.fromhex(sig)))
        print(f"{label:28s} sig={sig[:20]}...  reference wire pipeline: {res[label][0]:15s} stock cofactorless Ed25519 verify: {res[label][1]}")

    # vector coverage
    n_sig = n_small = 0

    def scan(o) -> None:
        nonlocal n_sig, n_small
        if isinstance(o, dict):
            pol = o.get("policy")
            if isinstance(pol, dict) and pol.get("alg") in ("ed25519", "ssh-ed25519", "fido2-eddsa") and isinstance(o.get("sigs"), list):
                for e in o["sigs"]:
                    if isinstance(e, dict) and isinstance(e.get("sig"), str) and len(e["sig"]) == 128:
                        n_sig += 1
                        n_small += is_small_order_enc(e["sig"][:64])
            for x in o.values():
                scan(x)
        elif isinstance(o, list):
            for x in o:
                scan(x)

    for name in ("security-conformance", "refusal-coverage-matrix", "wire-jcs-and-hashes", "constraints-and-schemas"):
        scan(json.loads((ROOT / "vectors" / f"{name}.json").read_text(encoding="utf-8")))
    spec = [(c["id"], is_small_order_enc(c["sig_hex"][:64])) for c in w["ed25519_speccheck"]]
    mr = w["artifact_and_log_primitives"]["ed25519_mixed_order_R_reject"]
    mr_ref = sl.ed25519_verify(bytes.fromhex(mr["msg_hex"]), mr["pk_hex"], mr["sig_hex"])
    mr_stock = stock_cofactorless_verify(bytes.fromhex(mr["msg_hex"]), bytes.fromhex(mr["pk_hex"]), bytes.fromhex(mr["sig_hex"]))
    print(f"Ed25519-family envelope signatures in vectors: {n_sig}; with small-order R: {n_small}")
    print(f"ed25519_speccheck cases with small-order R: {[i for i, s in spec if s]} (of {[i for i, _ in spec]})")
    print(f"ed25519_mixed_order_R_reject: reference verify={mr_ref}, stock cofactorless verify={mr_stock} (does not separate the two)")

    ok = (
        ok0 and res["honest signature"] == ("OK", True)
        and res["crafted R=identity, S=k*a"] == ("WIRE_SIGNATURE", True)
        and n_sig > 0 and n_small == 0 and not any(s for _, s in spec) and mr_ref is False and mr_stock is False
    )
    if ok:
        print("CONFIRMED: a key holder's R=identity signature is refused by the reference (WIRE_SIGNATURE) but accepted by stock cofactorless Ed25519 verification, and no published vector contains a small-order R")
        return 0
    print("NOT REPRODUCED: behaviour or vector coverage differs from the claim")
    return 1


if __name__ == "__main__":
    sys.exit(main())

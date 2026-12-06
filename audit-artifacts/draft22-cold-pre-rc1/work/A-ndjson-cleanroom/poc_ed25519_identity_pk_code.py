#!/usr/bin/env python3
"""PoC A-02: the same Ed25519 identity-point public key is a WIRE_KEY refusal per SPEC-01 and in
negative_signaturesets, but RUNNERS §5.1 pins REFUSE / WIRE_SIGNATURE for ed25519_speccheck#ed25519-small-order-identity-pk
(the vector itself carries no expected_refusal), and the canonical NDJSON follows RUNNERS.

Runs from the repo root, offline, deterministic.  Exit 0 = CONFIRMED, 1 = NOT-CONFIRMED, 2 = error.
"""
import gzip
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
P = 2 ** 255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P


def decode_point(h):
    b = bytes.fromhex(h)
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - x2) % P:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return x, y


def find_line(path, needle):
    for i, l in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if needle in l:
            return i, l
    return None, None


def main():
    s63, l63 = find_line("spec/SPEC-01-wire-and-crypto.md", "NOT one of the 8 small-order points (including the identity point; rejected with `WIRE_KEY`)")
    s240, _ = find_line("spec/SPEC-01-wire-and-crypto.md", "Any invalid curve point or forbidden key refuses **`WIRE_KEY`**")
    r272, l272 = find_line("vectors/RUNNERS.md", "- `ed25519_speccheck[]`")
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    spec_it = next(it for it in w["ed25519_speccheck"] if it["id"] == "ed25519-small-order-identity-pk")
    sig_it = next(it for it in w["three_hashes_and_signatureset"]["negative_signaturesets"] if it["id"] == "sigset-ed25519-small-order-pk")
    pk = spec_it["pubkey_hex"]
    pt = decode_point(pk)
    same_pk = sig_it["object"]["signatures"]["policy"]["pks"] == [pk]
    ref = {json.loads(l)["id"]: json.loads(l) for l in gzip.open(os.path.join(HERE, "..", "lead", "runs", "canonical_full_seed1.ndjson.gz")).read().decode().splitlines()}
    r1 = ref["ed25519_speccheck#ed25519-small-order-identity-pk"]
    r2 = ref["negative_signaturesets#sigset-ed25519-small-order-pk"]
    print("SPEC-01-wire-and-crypto.md:%s ed25519 key encoding: '... NOT one of the 8 small-order points (including the identity point; rejected with `WIRE_KEY`)'" % s63)
    print("SPEC-01-wire-and-crypto.md:%s 'Any invalid curve point or forbidden key refuses WIRE_KEY'" % s240)
    print("RUNNERS.md:%s %s" % (r272, l272.strip()))
    print("vector ed25519_speccheck#%s: pubkey_hex=%s decodes to (x,y)=%s (identity point: %s); expected_valid=%s; expected_refusal=%s" % (
        spec_it["id"], pk, pt, pt == (0, 1), spec_it["expected_valid"], spec_it.get("expected_refusal", "<absent>")))
    print("vector negative_signaturesets#%s: same pk=%s, expected_refusal=%s" % (sig_it["id"], same_pk, sig_it["expected_refusal"]))
    print("canonical rows: %s / %s" % (json.dumps(r1, sort_keys=True), json.dumps(r2, sort_keys=True)))
    ok = (s63 and pt == (0, 1) and "expected_refusal" not in spec_it and "\"WIRE_SIGNATURE\"" in l272 and same_pk
          and sig_it["expected_refusal"] == "WIRE_KEY" and r1["refusal_code"] == "WIRE_SIGNATURE" and r2["refusal_code"] == "WIRE_KEY")
    if ok:
        print("RESULT: CONFIRMED identity-point Ed25519 pk: SPEC-01:%d + negative_signaturesets -> WIRE_KEY, but RUNNERS:%d + canonical row "
              "ed25519_speccheck#ed25519-small-order-identity-pk -> WIRE_SIGNATURE (code not carried by the vector)" % (s63, r272))
        return 0
    print("RESULT: NOT-CONFIRMED codes are consistent")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa
        print("RESULT: NOT-CONFIRMED error: %r" % (exc,))
        sys.exit(2)

#!/usr/bin/env python3
"""WIRE-09: `SignatureEntry.pk` (`sigs[].pk`) is never curve-validated by the Step 9b.3 WIRE_KEY pass.

SPEC-01 §7 Step 9b.3: "Validate EVERY typed key field at its schema-defined path (bip340 x-only
secp256k1 …) - even if unused in the current signature subset - … accumulating errors across the
entire document … Any invalid curve point or forbidden key refuses WIRE_KEY." Step 9b.3 precedes
Step 9b.4 (WIRE_SIGNATURE). `schemas/common.schema.json#/$defs/SignatureEntry/properties/pk` is
`$ref XOnlyPubkey64` ("Valid BIP-340 x-only secp256k1 public key").

`_collect_curve_key_errors` (tools/seallink_verifier.py:384-484) has no rule for a member named
`pk` outside a `kind:"key"` ScriptPolicy, so:
  (1) top-level envelope, off-curve `signatures.sigs[0].pk`  -> WIRE_SIGNATURE (9b.4) instead of WIRE_KEY (9b.3);
  (2) envelopes EMBEDDED in unsigned carriers (`seallink-ticket/1`, `seallink-log-fraud/1`): the
      wire pipeline ADMITS the document although it contains an invalid curve point in a typed key field.

Run from the repo root:
    .temp/venv/bin/python audit-artifacts/spec3-auth/poc_wire_09_sig_entry_pk_skips_wire_key_pass.py
Exit status 0 iff the defect reproduces.
"""
import copy
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402

OFF_CURVE_X = "00" * 32  # x = 0: x^3 + 7 = 7 is a quadratic non-residue mod p -> no secp256k1 point
ALL = sorted(sv.ALL_OPTIONAL_MODULES)  # ticket needs artifact-notarization; nothing here depends on FIDO2


def wire(obj):
    v = sv.Tier1Verifier(enabled_modules=ALL)
    try:
        ok, res = v.verify_wire_bytes(sl.jcs_encode(obj))
    except Exception as exc:
        return f"EXCEPTION {type(exc).__name__}: {exc}"
    return "ADMIT" if ok else res


def find_first(node, pred):
    if isinstance(node, dict):
        if pred(node):
            return node
        for v in node.values():
            r = find_first(v, pred)
            if r is not None:
                return r
    elif isinstance(node, list):
        for v in node:
            r = find_first(v, pred)
            if r is not None:
                return r
    return None


def sig_entry_paths(node, path=()):
    """Yield paths of every `sigs[i]` entry (dict with pk+sig) inside the document."""
    if isinstance(node, dict):
        if "sigs" in node and isinstance(node["sigs"], list):
            for i, e in enumerate(node["sigs"]):
                if isinstance(e, dict) and "pk" in e:
                    yield path + ("sigs", i)
        for k, v in node.items():
            yield from sig_entry_paths(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from sig_entry_paths(v, path + (i,))


def get(node, path):
    for p in path:
        node = node[p]
    return node


def main() -> int:
    assert not sl.is_valid_xonly_pubkey(OFF_CURVE_X)
    sec = json.loads((ROOT / "vectors" / "security-conformance.json").read_text(encoding="utf-8"))

    # ---- (1) top-level signed envelope --------------------------------------------------------
    sk = sl.deterministic_privkey("poc-wire-09")
    grant = find_first(sec, lambda n: isinstance(n.get("payload"), dict) and n["payload"].get("type") == "seallink-grant/1"
                       and "signatures" in n and wire(n) == "ADMIT")
    env = sl.sign_envelope(copy.deepcopy(grant["payload"]), [sk])
    base = wire(env)
    print(f"POSITIVE CONTROL  grant envelope                                         -> {base}")

    neg = copy.deepcopy(env)
    neg["signatures"]["policy"]["pks"] = [OFF_CURVE_X]
    neg["signatures"]["sigs"][0]["pk"] = OFF_CURVE_X
    r_neg = wire(neg)
    print(f"NEGATIVE CONTROL  off-curve key in signatures.policy.pks[0]             -> {r_neg} (want WIRE_KEY)")

    atk = copy.deepcopy(env)
    atk["signatures"]["sigs"][0]["pk"] = OFF_CURVE_X
    r_top = wire(atk)
    print(f"ATTACK (1)        off-curve key ONLY in signatures.sigs[0].pk           -> {r_top}   spec: WIRE_KEY (9b.3 before 9b.4)")

    # ---- (2) embedded envelopes in an unsigned carrier ----------------------------------------
    ticket = find_first(sec, lambda n: n.get("type") == "seallink-ticket/1" and wire(n) == "ADMIT")
    t_base = wire(ticket)
    paths = list(sig_entry_paths(ticket))
    print(f"POSITIVE CONTROL  seallink-ticket/1 from vectors ({len(paths)} embedded sig entries) -> {t_base}")

    t_neg = copy.deepcopy(ticket)
    pol_path = paths[0][:-2] + ("policy", "pks")
    get(t_neg, pol_path)[0] = OFF_CURVE_X
    r_tneg = wire(t_neg)
    print(f"NEGATIVE CONTROL  off-curve key in embedded {'/'.join(map(str, pol_path))}[0] -> {r_tneg} (want WIRE_KEY)")

    t_atk = copy.deepcopy(ticket)
    for p in paths:
        get(t_atk, p)["pk"] = OFF_CURVE_X
    r_tatk = wire(t_atk)
    print(f"ATTACK (2)        off-curve key in ALL {len(paths)} embedded sigs[].pk fields          -> {r_tatk}   spec: WIRE_KEY")

    controls_ok = base == "ADMIT" and r_neg == "WIRE_KEY" and t_base == "ADMIT" and r_tneg == "WIRE_KEY" and paths
    print()
    if not controls_ok:
        print("RESULT: controls failed -> fixture problem, NOT a confirmed reproduction")
        return 2
    if r_top == "WIRE_SIGNATURE" and r_tatk == "ADMIT":
        print("RESULT: VULNERABLE - sigs[].pk is a typed key field that the WIRE_KEY pass never visits")
        return 0
    print("RESULT: not reproduced")
    return 1


if __name__ == "__main__":
    sys.exit(main())

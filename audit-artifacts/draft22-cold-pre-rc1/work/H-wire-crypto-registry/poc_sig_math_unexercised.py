#!/usr/bin/env python3
"""PoC (slice H): for which signature algorithms does NO vector contain a well-formed but cryptographically invalid
signature (so a verifier that never evaluates the signature equation for that algorithm passes every vector)?

Method (clean-room, SPEC-01 §4.1/§4.2 only):
 * collect every signature entry ({payload, signatures} envelopes and guardian_approvals[i].signatures; digest per
   SPEC-01 §4.2) inside every REFUSE-expecting case of the 9 suites (security-conformance.json parsed once,
   refusal-coverage-matrix.json, wire-jcs negative_signaturesets / ed25519_speccheck / fido2_wire_checks);
 * per algorithm, a mutant verifier skips ONLY the final signature equation (BIP-340 R check, ECDSA R.x == r,
   Ed25519 [S]B == R + [k]A) while keeping every encoding/range/low-S/small-order/WebAuthn check;
 * an algorithm is "unexercised" if no entry flips from invalid to valid under its mutant (positive cases cannot
   kill such a mutant by construction);
 * demonstrate the consequence: tamper a valid positive vector payload of each unexercised algorithm and keep its
   signature: the full verifier refuses WIRE_SIGNATURE, the mutant ADMITs.
RESULT: CONFIRMED iff >= 1 algorithm is unexercised.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import VECTOR_FILES, rp, jcs_bytes, h_tag, write_json, LOGDIR, result
import hcrypto as C
import hwire as W

ALGS = ["bip340", "p256", "ed25519", "ssh-ed25519", "fido2-es256", "fido2-eddsa"]
entries = []  # (where, expected, alg, pk, sig, digest, entry, rp_id)


def take(ss, dg, where, exp):
    if not isinstance(ss, dict):
        return
    pol = ss.get("policy", {})
    alg = pol.get("alg", "bip340")
    for s in ss.get("sigs", []):
        if isinstance(s, dict) and "pk" in s and "sig" in s:
            entries.append((where, exp, alg, s["pk"], s["sig"], dg, s, pol.get("rp_id")))


def walk(n, where, exp):
    if isinstance(n, dict):
        pl = n.get("payload")
        if isinstance(pl, dict) and isinstance(pl.get("type"), str):
            try:
                dg = h_tag(pl["type"], jcs_bytes(pl))
            except Exception:
                dg = None
            if dg is not None:
                take(n.get("signatures"), dg, where, exp)
                for g in n.get("guardian_approvals", []) if isinstance(n.get("guardian_approvals"), list) else []:
                    try:
                        ad = h_tag("seallink-guardian-approval/1", dg + g["slot"].to_bytes(4, "big") + g["guardian_name"].encode())
                        take(g["signatures"], ad, where + "/ga", exp)
                    except Exception:
                        pass
        for v in n.values():
            walk(v, where, exp)
    elif isinstance(n, list):
        for v in n:
            walk(v, where, exp)


prim = []  # standalone primitive negatives: (where, alg, pk, msg_or_digest, sig, extra)
for vf in VECTOR_FILES:
    with open(rp(vf), encoding="utf-8") as f:
        d = json.load(f)
    if vf.endswith("security-conformance.json"):
        for c in d["cases"]:
            if c["expected_verdict"] == "REFUSE":
                walk(c.get("inputs"), "security-conformance.json#" + c["id"], c["expected_refusal"])
        del d
    elif vf.endswith("refusal-coverage-matrix.json"):
        for c in d["cases"]:
            walk(c, "refusal-coverage-matrix.json#" + str(c.get("id", c.get("code"))), "REFUSE")
    elif vf.endswith("wire-jcs-and-hashes.json"):
        for x in d["three_hashes_and_signatureset"]["negative_signaturesets"]:
            walk(x["object"], "wire-jcs#negative_signaturesets/" + x["id"], x["expected_refusal"])
        for x in d["ed25519_speccheck"]:
            if not x["expected_valid"]:
                prim.append(("wire-jcs#ed25519_speccheck/" + x["id"], "ed25519", x["pubkey_hex"], x["msg_hex"], x["sig_hex"], None))
        m = d["artifact_and_log_primitives"]["ed25519_mixed_order_R_reject"]
        prim.append(("wire-jcs#ed25519_mixed_order_R_reject", "ed25519", m["pk_hex"], m["msg_hex"], m["sig_hex"], None))
        for x in d["fido2_wire_checks"]:
            if not x["expected_valid"]:
                prim.append(("wire-jcs#fido2_wire_checks/" + x["id"], x["alg"], x["pubkey_hex"], x["digest_hex"], x["sig_hex"], x))
    elif vf.endswith("constraints-and-schemas.json"):
        for k in ("negative_schema_fixtures", "negative_semantic_fixtures"):
            for x in d[k]:
                walk(x["object"], f"constraints-and-schemas#{k}/{x['id']}", x["expected_refusal"])
    else:  # traces: sequential; take every step marked refuse if any (conservative: include all)
        walk(d, os.path.basename(vf), "?")


def prim_eval(mut_alg):
    out = []
    for p in prim:
        m = p[1] != mut_alg
        if p[1] == "ed25519":
            out.append(C.ed25519_verify_strict(bytes.fromhex(p[2]), bytes.fromhex(p[3]), bytes.fromhex(p[4]), math=m))
        else:
            x = p[5]
            ok, _ = W.fido2_verify(x["alg"], bytes.fromhex(x["pubkey_hex"]), x["rp_id"], bytes.fromhex(x["authenticator_data_hex"]),
                                   bytes.fromhex(x["client_data_hex"]), bytes.fromhex(x["digest_hex"]), bytes.fromhex(x["sig_hex"]), math=m)
            out.append(ok)
    return out


# full verification once (only entries that are invalid under the full verifier can flip under a mutant)
W.MATH_SKIP = frozenset()
base = []
for e in entries:
    try:
        base.append(W.verify_sig(e[2], e[3], e[4], e[5], e[6], e[7]))
    except Exception:
        base.append(False)
pbase = prim_eval(None)
inv_idx = [i for i, ok in enumerate(base) if not ok]
counts = {a: sum(1 for e in entries if e[2] == a) for a in ALGS}
rows = {}
for a in ALGS:
    W.MATH_SKIP = frozenset([a])
    flips = []
    for i in inv_idx:
        e = entries[i]
        if e[2] != a:
            continue
        try:
            if W.verify_sig(e[2], e[3], e[4], e[5], e[6], e[7]):
                flips.append((e[0], e[1]))
        except Exception:
            pass
    W.MATH_SKIP = frozenset()
    pm = prim_eval(a)
    pflips = [prim[j][0] for j in range(len(prim)) if pm[j] and not pbase[j]]
    rows[a] = {"entries_in_refuse_cases": counts[a], "invalid": sum(1 for i in inv_idx if entries[i][2] == a),
               "flips": flips, "primitive_flips": pflips}
# case-level: a flip only matters if the case's expected refusal is not produced by an earlier pipeline stage
PRE_SIG = {"WIRE_JSON", "WIRE_SIZE", "WIRE_DUPLICATE", "WIRE_VALUE", "WIRE_NUMBER", "WIRE_STRING", "WIRE_NOT_CANONICAL",
           "WIRE_TYPE", "WIRE_MEMBER", "WIRE_INTEGER", "WIRE_KEY", "ACTION_UNSUPPORTED"}
for a in ALGS:
    rows[a]["case_level_flips"] = [f for f in rows[a]["flips"] if f[1] not in PRE_SIG]
unexercised = [a for a in ALGS if not rows[a]["case_level_flips"] and not rows[a]["primitive_flips"]]
print(f"signature entries inside REFUSE-expecting cases: {len(entries)}; standalone primitive negatives: {len(prim)}")
for a in ALGS:
    r = rows[a]
    print(f"  {a:12s} entries={r['entries_in_refuse_cases']:4d} invalid={r['invalid']:3d} "
          f"equation-skip mutant killed by: {len(r['case_level_flips'])} case entries (of {len(r['flips'])} raw flips) + {len(r['primitive_flips'])} primitive vectors"
          f"  {'UNEXERCISED' if a in unexercised else ''}  e.g. {(r['case_level_flips'] + r['primitive_flips'])[:2]}")

# consequence demo: tampered positive vector + kept signature
V = json.load(open(rp("vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))["device_signature_algorithms"]
demo = {}
for a, key in (("p256", "owner_command_p256_low_s"), ("ssh-ed25519", "owner_command_ssh_ed25519"),
               ("fido2-es256", "owner_command_fido2_es256"), ("fido2-eddsa", "owner_command_fido2_eddsa"),
               ("ed25519", "owner_command_ed25519")):
    env = json.loads(json.dumps(V[key]["object"]))
    env["payload"]["command"] = env["payload"]["command"]  # keep schema-valid; change who/what it targets
    env["payload"]["target_executor"] = "id/attacker-station"
    raw = jcs_bytes(env)
    mods = ("core", "webauthn-fido2") if a.startswith("fido2") else ("core",)
    if a.startswith("fido2"):
        # keep clientData.challenge consistent with the TAMPERED payload is impossible without the key; the mutant
        # under test here is the equation skip, so we tamper only bytes outside the signed message instead:
        env = json.loads(json.dumps(V[key]["object"]))
        s0 = env["signatures"]["sigs"][0]
        sig = bytearray(bytes.fromhex(s0["sig"]))
        sig[5 if a == "fido2-es256" else 33] ^= 1  # corrupt r (es256) / S low bytes (eddsa, S < L kept)
        s0["sig"] = sig.hex()
        raw = jcs_bytes(env)
    full = W.run_wire(raw, enabled_modules=mods)
    W.MATH_SKIP = frozenset([a])
    mut = W.run_wire(raw, enabled_modules=mods)
    W.MATH_SKIP = frozenset()
    demo[a] = {"full": full[:2], "mutant": mut[:2]}
    print(f"  demo {a:12s} ({'tampered payload' if not a.startswith('fido2') else 'corrupted signature'}): full -> {full[:2]}  equation-skip mutant -> {mut[:2]}")
write_json(os.path.join(LOGDIR, "poc_sig_math_unexercised.json"), {"rows": rows, "unexercised": unexercised, "demo": demo})
result(bool(unexercised), f"no vector holds a well-formed but cryptographically invalid signature for {unexercised}; "
       f"an equation-skipping verifier passes all vectors and admits forged envelopes")

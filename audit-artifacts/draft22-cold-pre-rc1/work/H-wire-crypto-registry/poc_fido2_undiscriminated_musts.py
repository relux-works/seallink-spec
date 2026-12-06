#!/usr/bin/env python3
"""PoC (slice H): webauthn-fido2 MUSTs of SPEC-01 §4.1 that no vector can detect (surviving check-deletion mutants).

Collects EVERY FIDO2 signature entry in the 9 vector suites (security-conformance.json parsed once; envelopes whose
policy.alg is fido2-*, digest = H_tag(payload.type, JCS(payload))) plus the 21 fido2_wire_checks, verifies each with
hwire.fido2_verify (clean-room, SPEC-01 §4.1 only), then re-runs the whole set once per "mutant" verifier that deletes
exactly one §4.1 check.  A mutant whose per-entry results are identical to the full verifier on EVERY entry cannot be
caught by any vector (any runner outcome is a function of these per-entry results), i.e. that MUST has no
discriminating negative vector.
Also shows that security-conformance.json `d18-m01-cbor-tag2-bignum-noncanonical-refuse` (the only vector aimed at the
RFC 8949 preferred-serialization bignum rule) carries a signature that is invalid independently of its CBOR.
RESULT: CONFIRMED iff >= 1 §4.1 MUST survives.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import VECTOR_FILES, rp, jcs_bytes, h_tag, write_json, LOGDIR, result
import hwire as W

entries = []  # (where, alg, pk, rp_id, ad, cdj, digest, sig)


def walk(n, where):
    if isinstance(n, dict):
        if isinstance(n.get("payload"), dict) and isinstance(n.get("signatures"), dict):
            pol = n["signatures"].get("policy", {})
            if pol.get("alg") in ("fido2-es256", "fido2-eddsa") and isinstance(n["payload"].get("type"), str):
                dg = h_tag(n["payload"]["type"], jcs_bytes(n["payload"]))
                for s in n["signatures"].get("sigs", []):
                    try:
                        entries.append((where, pol["alg"], bytes.fromhex(s["pk"]), pol.get("rp_id"),
                                        bytes.fromhex(s["authenticator_data_hex"]), bytes.fromhex(s["client_data_hex"]), dg,
                                        bytes.fromhex(s["sig"])))
                    except (KeyError, ValueError):
                        pass
        for v in n.values():
            walk(v, where)
    elif isinstance(n, list):
        for v in n:
            walk(v, where)


for vf in VECTOR_FILES:
    with open(rp(vf), encoding="utf-8") as f:
        d = json.load(f)
    if vf.endswith("security-conformance.json"):
        for c in d["cases"]:
            walk(c.get("inputs"), f"security-conformance.json#{c['id']}")
        del d
        continue
    if vf.endswith("wire-jcs-and-hashes.json"):
        for x in d["fido2_wire_checks"]:
            entries.append((f"wire-jcs-and-hashes.json#fido2_wire_checks/{x['id']}", x["alg"], bytes.fromhex(x["pubkey_hex"]),
                            x["rp_id"], bytes.fromhex(x["authenticator_data_hex"]), bytes.fromhex(x["client_data_hex"]),
                            bytes.fromhex(x["digest_hex"]), bytes.fromhex(x["sig_hex"])))
    walk(d, os.path.basename(vf))


def run(skip=frozenset()):
    out = []
    for e in entries:
        try:
            ok, why = W.fido2_verify(e[1], e[2], e[3], e[4], e[5], e[6], e[7], skip=skip)
        except Exception as ex:  # a mutant may expose malformed data to later checks
            ok, why = False, "exception " + type(ex).__name__
        out.append((ok, why))
    return out


base = run()
MUSTS = {
    "rpIdHash": "authenticator_data[0:32] == SHA256(UTF8(rp_id))",
    "UP": "authenticator_data[32] & 0x01 == 0x01 (unconditional UP)",
    "AT": "authenticator_data[32] & 0x40 == 0x00",
    "ED0-trailing": "ED == 0 => len(authenticator_data) == 37",
    "CBOR": "ED == 1 => exactly one deterministic RFC 8949 §4.2.1 map (whole check)",
    "CBOR-bignum": "RFC 8949 §4.2.1 preferred serialization of tag-2/3 bignums (incl. d18-m01 intent)",
    "ij-bom": "clientDataJSON: no BOM",
    "ij-depth": "clientDataJSON: depth <= 16",
    "ij-dup": "clientDataJSON: no duplicate member names",
    "ij-unsafe-int": "clientDataJSON: integers within [-(2^53-1), 2^53-1]",
    "ij-nonfinite": "clientDataJSON: no non-finite numbers / overflowed exponents (1e9999)",
    "ij-surrogate": "clientDataJSON: no unpaired surrogates",
    "ij-nonchar": "clientDataJSON: no Unicode noncharacters",
    "ij-root": "clientDataJSON: object root",
    "type": "clientData.type == \"webauthn.get\"",
    "challenge": "clientData.challenge == base64url_nopad(digest)",
    "crossOrigin": "clientData.crossOrigin != true",
    "topOrigin": "clientData.topOrigin absent",
    "origin": "clientData.origin strict https://<host>[:port] bound to rp_id (or native allowlist)",
}
rows = {}
for m, desc in MUSTS.items():
    mut = run(frozenset([m]))
    changed = [entries[i][0] for i in range(len(entries)) if mut[i][0] != base[i][0]]
    rows[m] = {"rule": desc, "entries_changed": len(changed), "examples": changed[:3]}
survivors = [m for m, r in rows.items() if r["entries_changed"] == 0]
print(f"FIDO2 signature entries in all vectors: {len(entries)} (valid under full SPEC-01 §4.1 checks: {sum(b[0] for b in base)})")
for m, r in rows.items():
    print(f"  delete {m:14s} -> {r['entries_changed']:3d} entries change  {'SURVIVES' if not r['entries_changed'] else 'killed'}  ({r['rule']})")
d18 = [i for i, e in enumerate(entries) if "d18-m01-cbor-tag2-bignum" in e[0]]
for i in d18:
    full = base[i]
    nob = run.__wrapped__ if hasattr(run, "__wrapped__") else None
    e = entries[i]
    ok_nob, why_nob = W.fido2_verify(e[1], e[2], e[3], e[4], e[5], e[6], e[7], skip=frozenset(["CBOR-bignum"]))
    print(f"  d18-m01: full verifier -> {full}; without bignum rule -> {(ok_nob, why_nob)} "
          f"(signature over authData||SHA256(clientDataJSON) is invalid, so the row is REFUSE/WIRE_SIGNATURE either way)")
# The only entry that kills the `challenge` mutant is in a case whose expected refusal comes from Step 8 (schema),
# so at case level the challenge-blind verifier is indistinguishable too.
case_level = []
with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    sc = {c["id"]: c for c in json.load(f)["cases"]}
for m, r in rows.items():
    if 0 < r["entries_changed"] <= 2:
        stages = []
        for w in r["examples"]:
            if w.startswith("security-conformance.json#"):
                c = sc[w.split("#", 1)[1]]
                stages.append((w.split("#", 1)[1], c["expected_verdict"], c["expected_refusal"]))
            else:
                stages.append((w, "REFUSE", "WIRE_SIGNATURE"))
        r["killing_cases"] = stages
        if all(code in ("WIRE_MEMBER", "WIRE_TYPE", "WIRE_SIZE", "WIRE_JSON") for _, _, code in stages):
            case_level.append(m)
del sc
for m in case_level:
    print(f"  case-level survivor: {m} -- its only killing entries sit in cases refused at Step 8 or earlier: {rows[m]['killing_cases']}")
survivors_case = survivors + case_level
# Concrete false ADMIT under the surviving challenge-blind mutant: tamper a FIDO2-signed owner-command payload.
V = json.load(open(rp("vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
env = json.loads(json.dumps(V["device_signature_algorithms"]["owner_command_fido2_es256"]["object"]))
env["payload"]["target_executor"] = "id/attacker-station"
env["payload"]["nonce"] = "00" * 32
raw = jcs_bytes(env)
W.FIDO_SKIP = frozenset()
full = W.run_wire(raw, enabled_modules=("core", "webauthn-fido2"))
W.FIDO_SKIP = frozenset(["challenge"])
blind = W.run_wire(raw, enabled_modules=("core", "webauthn-fido2"))
W.FIDO_SKIP = frozenset()
print(f"  tampered owner_command_fido2_es256 (target_executor/nonce changed, original signature kept): "
      f"full verifier -> {full[:2]}; challenge-blind verifier -> {blind[:2]}")
write_json(os.path.join(LOGDIR, "poc_fido2_undiscriminated_musts.json"),
           {"entries": len(entries), "rows": rows, "survivors": survivors, "case_level_survivors": case_level,
            "tamper_demo": {"full": full, "challenge_blind": blind}})
survivors = survivors_case
result(bool(survivors), f"{len(survivors)} SPEC-01 §4.1 MUST(s) have no discriminating vector: {survivors}")

#!/usr/bin/env python3
"""PoC (slice H): SPEC-01 §7 Step 9b.3 is "schema-path-driven" ("Validate EVERY typed key field at its schema-defined
path"), but schemas/common.schema.json#/$defs/DeviceSignatureEntry.pk is an UNTYPED pattern
(^([0-9a-f]{64}|0[23][0-9a-f]{64})$), unlike SignatureEntry.pk ($ref XOnlyPubkey64).  Vector
security-conformance `d19-mc1-wire-sigset-offcurve-sig-entry-pk` (seallink-invocation/1, whose `signatures` is a
DeviceSignatureSet) puts an off-curve sigs[0].pk that is NOT in policy.pks and expects WIRE_KEY.
  R1 (literal: only schema-typed key fields at Step 9b.3)  -> Step 9b.4 "pk present in policy.pks" -> WIRE_SIGNATURE;
  R2 (sigs[].pk typed by policy.alg, a rule stated nowhere) -> Step 9b.3 -> WIRE_KEY (= vector).
The PoC (1) checks the schema facts, (2) runs the vector through the clean-room SPEC-01 §7 pipeline under R1 and R2,
(3) counts every DeviceSignatureSet sig entry in all security/matrix cases whose pk is not a valid key for policy.alg,
to size the blast radius.  RESULT: CONFIRMED iff R1 != vector outcome == R2.
Run from the repo root with the venv python (-P -s)."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hlib import rp, schema_docs, read_text, result, write_json, LOGDIR
import hcrypto as C
import hwire as W
import run_raw_wire_cases as R  # noqa: E402  (re-uses its RFC 8785 serialiser and runner)

common = schema_docs()["schemas/common.schema.json"]["$defs"]
inv = schema_docs()["schemas/invocation.schema.json"]["$defs"]
fact1 = "$ref" not in common["DeviceSignatureEntry"]["properties"]["pk"]
fact2 = common["SignatureEntry"]["properties"]["pk"].get("$ref", "").endswith("XOnlyPubkey64")
fact3 = inv["Invocation"]["properties"]["signatures"]["$ref"].endswith("DeviceSignatureSet")
s01 = read_text("spec/SPEC-01-wire-and-crypto.md")
fact4 = "schema-path-driven" in s01 and "at its schema-defined path" in s01
print(f"DeviceSignatureEntry.pk untyped pattern: {fact1}; SignatureEntry.pk -> XOnlyPubkey64: {fact2}; "
      f"Invocation.signatures -> DeviceSignatureSet: {fact3}; SPEC-01 9b.3 'schema-path-driven ... schema-defined path': {fact4}")

with open(rp("vectors/security-conformance.json"), encoding="utf-8") as f:
    cases = json.load(f)["cases"]
case = next(c for c in cases if c["id"] == "d19-mc1-wire-sigset-offcurve-sig-entry-pk")
res = {}
for name, flag in (("R1 literal", False), ("R2 alg-typed", True)):
    W.TYPE_SIG_ENTRY_PK = flag
    res[name] = R.run_case(case["inputs"], case["module"])[:2]
W.TYPE_SIG_ENTRY_PK = False
print(f"vector expects {case['expected_verdict']}/{case['expected_refusal']} (rules tag {case.get('rules')}); "
      f"R1 -> {res['R1 literal']}; R2 -> {res['R2 alg-typed']}")

# blast radius: every DeviceSignatureSet-shaped sig entry whose pk is invalid for policy.alg
ALGKEY = {"bip340": C.k1_xonly_ok, "p256": C.p256_compressed_ok, "fido2-es256": C.p256_compressed_ok,
          "ed25519": C.ed25519_pubkey_ok, "ssh-ed25519": C.ed25519_pubkey_ok, "fido2-eddsa": C.ed25519_pubkey_ok}
hits = []


def walk(n, cid, exp):
    if isinstance(n, dict):
        ss = n.get("signatures")
        if isinstance(ss, dict) and isinstance(ss.get("policy"), dict) and isinstance(ss.get("sigs"), list):
            alg = ss["policy"].get("alg", "bip340")
            pks = ss["policy"].get("pks", [])
            for e in ss["sigs"]:
                if isinstance(e, dict) and isinstance(e.get("pk"), str) and alg in ALGKEY:
                    try:
                        okk = ALGKEY[alg](bytes.fromhex(e["pk"]))
                    except ValueError:
                        okk = False
                    if not okk and e["pk"] not in pks:
                        hits.append((cid, exp, alg, e["pk"][:16]))
        for v in n.values():
            walk(v, cid, exp)
    elif isinstance(n, list):
        for v in n:
            walk(v, cid, exp)


for c in cases:
    walk(c.get("inputs"), c["id"], (c["expected_verdict"], c["expected_refusal"]))
print(f"sig entries with an invalid-for-alg pk that is absent from policy.pks, across all security cases: {len(hits)}")
for h in hits:
    print("   ", h)
write_json(os.path.join(LOGDIR, "poc_device_sig_entry_pk_typing.json"), {"facts": [fact1, fact2, fact3, fact4],
                                                                         "outcomes": res, "hits": hits})
exp = (case["expected_verdict"], case["expected_refusal"])
result(fact1 and fact3 and fact4 and res["R1 literal"] != exp and res["R2 alg-typed"] == exp,
       f"literal Step 9b.3 reading gives {res['R1 literal']}, vector needs {exp}, reachable only by typing "
       f"DeviceSignatureEntry.pk by policy.alg (stated nowhere)")

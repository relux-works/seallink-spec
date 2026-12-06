#!/usr/bin/env python3
"""Which RUNNERS sentences are load-bearing?  Re-derives the NDJSON under plausible alternative readings (each a single
change to derive_ndjson.py's output) and prints whether the sha256 still equals the canonical d4f6c325...
Usage (repo root): PY alt_readings.py      (needs derived.ndjson from derive_ndjson.py)
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
from derive_ndjson import jcs  # noqa: E402

CANON = "d4f6c325098743169ccd5e02bb75b3a5a647b56158c089b3a351e8f79b8f35dc"


def digest(rows):
    return hashlib.sha256("".join(jcs(r) + "\n" for r in rows).encode()).hexdigest()


def main():
    base = [json.loads(l) for l in open(os.path.join(HERE, "derived.ndjson"), encoding="utf-8")]
    w = json.load(open("vectors/wire-jcs-and-hashes.json", encoding="utf-8"))
    sec_flag = {c["id"] for c in json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"] if "allow_malformed_chain" in c}
    out = []

    def variant(name, anchor, rows):
        d = digest(rows)
        out.append("%-78s %-26s rows=%d sha256=%s %s" % (name, anchor, len(rows), d[:16], "== canonical" if d == CANON else "DIFFERS"))

    variant("V0 baseline: RUNNERS §5-§7 read literally (derive_ndjson.py)", "-", base)
    # V1 draft.21 hard-coded DSA order
    old = ["owner_command_ed25519", "owner_command_p256_low_s", "owner_command_ssh_ed25519", "owner_command_fido2_es256", "owner_command_fido2_eddsa"]
    idx = [i for i, r in enumerate(base) if r["id"].startswith("device_signature_algorithms#")]
    v1 = list(base)
    by = {base[i]["id"].split("#")[1]: base[i] for i in idx}
    for i, k in zip(idx, old):
        v1[i] = by[k]
    variant("V1 device_signature_algorithms in draft.21 hard-coded order", "RUNNERS.md:271,390", v1)
    # V2 log_entry_digests including input_content_addr
    i = max(i for i, r in enumerate(base) if r["id"].startswith("artifact_and_log_primitives.log_entry_digests#"))
    v2 = base[:i + 1] + [dict(base[i], id="artifact_and_log_primitives.log_entry_digests#input_content_addr")] + base[i + 1:]
    variant("V2 log_entry_digests also emits #input_content_addr", "RUNNERS.md:282", v2)
    # V3 merkle_batch_0x02 sorted member key order
    idx = [i for i, r in enumerate(base) if r["id"].startswith("merkle_batch_0x02#")]
    blk = [base[i] for i in idx]
    key = {"root": "merkle_root", "negative_tampered_proof": "negative_tampered_proof"}
    blk2 = sorted(blk, key=lambda r: key.get(r["id"].split("#")[1], "proofs"))
    v3 = list(base)
    for i, r in zip(idx, blk2):
        v3[i] = r
    variant("V3 merkle_batch_0x02 rows in sorted member-key order (dict-section rule)", "RUNNERS.md:299,390", v3)
    # V4 top-level rfc9162 items also emitted under the documented alp prefix
    extra = [{"id": "artifact_and_log_primitives.rfc9162_consistency_proofs#" + it["id"], "ok": True,
              "refusal_code": "" if it["expected_valid"] else "CHAIN_FRAME_INVALID", "suite": "wire-jcs-and-hashes.json",
              "verdict": "PASS" if it["expected_valid"] else "REFUSE"} for it in w["rfc9162_consistency_proofs"]]
    rows = list(base) + extra
    direct = {"constraints-and-schemas.json", "ledger-scripts-and-opreturn.json", "wire-jcs-and-hashes.json"}
    order = {r_id: n for n, r_id in enumerate((r["suite"], r["id"]) for r in rows)}
    v4 = sorted(rows, key=lambda r: (r["suite"], r["id"].split("#", 1)[0] if r["suite"] in direct else "", order[(r["suite"], r["id"])]))
    variant("V4 rfc9162 items also emitted under artifact_and_log_primitives.* prefix", "RUNNERS.md:269,287", v4)
    # V5 a row for artifact_and_log_primitives.rules
    rows = list(base) + [{"id": "artifact_and_log_primitives.rules#0", "ok": True, "refusal_code": "", "suite": "wire-jcs-and-hashes.json", "verdict": "PASS"}]
    order = {r_id: n for n, r_id in enumerate((r["suite"], r["id"]) for r in rows)}
    v5 = sorted(rows, key=lambda r: (r["suite"], r["id"].split("#", 1)[0] if r["suite"] in direct else "", order[(r["suite"], r["id"])]))
    variant("V5 generic emitter also emits unlisted alp member 'rules' (#0)", "RUNNERS.md:275-292", v5)
    # V6 allow_malformed_chain copied into rows (schema-valid)
    v6 = [dict(r, allow_malformed_chain=True) if r["suite"] == "security-conformance.json" and r["id"] in sec_flag else r for r in base]
    variant("V6 rows copy case-level allow_malformed_chain (CanonicalNdjsonRow allows it)", "schema:6619 vs RUNNERS.md:366", v6)
    # V7 trace ids keyed by the vector 'suite' stem
    v7 = [dict(r, id=r["suite"][:-5] + "#" + r["id"].split("#")[1]) if r["suite"].startswith("trace-") else r for r in base]
    variant("V7 <trace_id> taken as the vector 'suite' stem (trace-01-mail-offline-revoke#step-1)", "RUNNERS.md:393", v7)
    # V8 suite = vector's own 'suite' field (no .json)
    v8 = [dict(r, suite=r["suite"][:-5]) for r in base]
    variant("V8 suite = vector document's own 'suite' value (no .json)", "RUNNERS.md:375", v8)
    # V9 SPEC-01:63 code for identity-point Ed25519 key
    v9 = [dict(r, refusal_code="WIRE_KEY") if r["id"] == "ed25519_speccheck#ed25519-small-order-identity-pk" else r for r in base]
    variant("V9 ed25519_speccheck identity-pk refuses WIRE_KEY (SPEC-01:63)", "RUNNERS.md:272 vs SPEC-01:63", v9)
    # V10 SPEC-05 literal RFC 9162 paraphrase: 4 positive standalone proofs + checkpoints_tree golden not reproduced
    bad = {"rfc9162_consistency_proofs#" + i for i in ("pow2-2-in-5-pass", "non-pow2-3-in-5-pass", "non-pow2-5-in-7-pass", "non-pow2-6-in-9-pass")}
    bad.add("artifact_and_log_primitives.rfc9162_checkpoints_tree#0")
    v10 = [dict(r, ok=False) if r["id"] in bad else r for r in base]
    variant("V10 SPEC-05:195 paraphrase followed literally (5 rows ok=false)", "SPEC-05:195", v10)
    print("\n".join(out))


if __name__ == "__main__":
    main()

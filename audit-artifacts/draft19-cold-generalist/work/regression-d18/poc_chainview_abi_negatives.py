#!/usr/bin/env python3
"""PoC (consistency, proposed MEDIUM): 32 security cases embed ChainView snapshots that violate the normative
ChainView ABI, and several expected codes rest on Python's tolerance of those violations.

SPEC-02 §2.2 (spec/SPEC-02-ledger-and-names.md:56-68, SL-LDGR-015) makes the ChainView snapshot fields
normative and "formally schema-described" in conformance/schemas/chainview.schema.json (ChainViewSnapshot,
ChainViewTx :177, ChainViewOpReturn :44, ChainViewNameUpdate :92); SPEC-02:67 says unconfirmed txs carry
`confirmed_height` "omitted — NEVER `null`". RUNNERS.md gives no rule for snapshots that violate the ABI,
and speclint only validates the snapshots of positive cases. This PoC validates every `chain` snapshot of every
security case with an independent Draft 2020-12 validator and classifies the failures:
  A  the malformation is the subject of the test and SPEC-02 §2.2 states the code (omitted health / clock /
     bracket / comparison-peer fields, foreign network)               -> consistent
  A2 derivable only by interpretation (malformed witness hex -> CHAIN_TX_CONSTRUCTION via SPEC-02 §5.1;
     non-hex name script -> CHAIN_SCRIPT_UNSUPPORTED via SPEC-02:68, which also allows NAME_HISTORY_UNAVAILABLE)
  B  the malformation is the subject of the test but no prose rule maps it to the expected code
     (e.g. non-list tx `inputs` -> GUARDIAN_INACTIVE, non-dict `rebracket_tip` -> CHAIN_CLOCK_ERROR,
     missing cp `block_hash` -> CRED_ANCHOR_MISSING, which SPEC-05:172 maps to CHAIN_UNHEALTHY)
  C  the malformation is incidental to the test intent: the vector simply encodes the snapshot in a shape the
     ABI forbids (`confirmed_height: null`, `opreturns` as hex strings, mempool update without `vout`)
A clean-room runner that loads snapshots through the published ABI cannot reach the tested logic in C and has
no rule for B.

Fix: re-encode C per the ABI (omit confirmed_height/block_hash; ChainViewOpReturn objects; add vout); for B
either add the mapping to SPEC-02 §2.2 / RUNNERS.md ("schema-invalid ChainView => <code>") or drop the cases.
"""
import collections
import json
import os
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Category A: SPEC-02 §2.2 rows that name the code for the omitted/malformed field
SPEC_MAPPED = {
    "observation_bracket": "CHAIN_OBSERVATION_VOID", "start": "CHAIN_OBSERVATION_VOID",
    "txindex": "CHAIN_UNHEALTHY", "in_ibd": "CHAIN_UNHEALTHY", "node_reachable": "CHAIN_UNHEALTHY",
    "best_header_height": "CHAIN_UNHEALTHY", "comparison_peers": "CHAIN_UNHEALTHY",
    "clock_watermark": "CHAIN_CLOCK_ERROR", "network": "CHAIN_MISMATCH",
}
INCIDENTAL = {  # test intent (from the case note) is not the ABI violation
    "d8-cov-duplicate-opreturn-outputs-refuse",
    "d10-l1-migration-mempool-only-predecessor-spend-refuse",
    "d12-h5-assent-mempool-role-rotation-without-rbh-refuse",
}


def main() -> int:
    from _common import make_validator_registry, schemas
    from jsonschema import Draft202012Validator
    reg, _ = make_validator_registry()
    cv = schemas()["conformance/schemas/chainview.schema.json"]
    v = Draft202012Validator({"$ref": cv["$id"]}, registry=reg)
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    total, bad = 0, []
    for c in sec:
        ch = c["inputs"].get("chain")
        if not isinstance(ch, dict):
            continue
        total += 1
        errs = sorted(v.iter_errors(ch), key=lambda e: len(list(e.absolute_path)))
        if errs:
            e = errs[0]
            path = [str(p) for p in e.absolute_path]
            bad.append((c, path, e.message))
    print(f"top-level case chain snapshots: {total}; ABI-invalid: {len(bad)} "
          f"(expected verdicts: {collections.Counter(c['expected_verdict'] for c, _, _ in bad)})")
    cats = collections.defaultdict(list)
    for c, path, msg in bad:
        key = path[-1] if path else (msg.split("'")[1] if "'" in msg else "")
        if path and path[0] == "comparison_peers":
            key = "comparison_peers"
        if c["id"] in INCIDENTAL:
            cat = "C"
        elif SPEC_MAPPED.get(key) == c["expected_refusal"]:
            cat = "A"
        elif c["expected_refusal"] == "CHAIN_TX_CONSTRUCTION" and c["runner"] == "invocation":
            cat = "A2"  # SPEC-02 §5.1: malformed witness/prevout -> CHAIN_TX_CONSTRUCTION (by interpretation)
        elif c["expected_refusal"] == "CHAIN_SCRIPT_UNSUPPORTED" and "output_script_hex" in path:
            cat = "A2"  # SPEC-02:68: unparseable history entry -> NAME_HISTORY_UNAVAILABLE / CHAIN_SCRIPT_UNSUPPORTED
        else:
            cat = "B"
        cats[cat].append((c["id"], c["expected_refusal"], "/".join(path[:6]) or "<root>", msg[:70]))
    for cat in ("A", "A2", "B", "C"):
        print(f"category {cat}: {len(cats[cat])}")
        for row in cats[cat]:
            print(f"   {row}")
    mig = next(c for c in sec if c["id"] == "d10-l1-migration-mempool-only-predecessor-spend-refuse")
    nulls = [t for t, tx in mig["inputs"]["chain"]["txs"].items() if "confirmed_height" in tx and tx["confirmed_height"] is None]
    print(f"d10-l1-migration...: txs with confirmed_height == null: {nulls[:2]} (SPEC-02:67 'omitted — NEVER `null`')")
    if len(bad) > 0 and cats["C"] and cats["B"]:
        print(f"CONFIRMED: {len(bad)} REFUSE cases use ABI-invalid ChainView snapshots; {len(cats['C'])} violate the "
              f"ABI incidentally and {len(cats['B'])} expect codes no prose rule assigns to the violation")
        return 0
    print("NOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())

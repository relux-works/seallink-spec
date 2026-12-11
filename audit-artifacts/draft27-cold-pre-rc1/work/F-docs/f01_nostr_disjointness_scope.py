#!/usr/bin/env python3
"""F-01: SL-IDEN-003 nostr key-disjointness scope — SPEC-02 §3.x and PROFILE-artifact-v1 (Tier-2 SPV) still scope it
"strictly" to `nostr.names._`, while SPEC-03 §1.1/§1.2 (owner of SL-IDEN-003, D26-FIX-04 / H-S1-05) requires ALL
`nostr.names.*` values and ALL `nostr.relays` keys.  ADR-017's Decision repeats the superseded scope.
The vector suite + reference follow SPEC-03.

Usage: python3 -I f01_nostr_disjointness_scope.py [REPO_ROOT]   -> RESULT: CONFIRMED if the contradiction is present.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/home/agent/seallink-spec-d27-cold-ced2a8-f")


def line(rel, n):
    return (ROOT / rel).read_text("utf-8").splitlines()[n - 1]


def find(rel, needle):
    for i, l in enumerate((ROOT / rel).read_text("utf-8").splitlines(), 1):
        if needle in l:
            return i, l
    return None, None


hits = {}
hits["SPEC-03 (all names + relays) A"] = find("spec/SPEC-03-identity-and-custody.md", "the combined set of all `nostr` keys (`nostr.names.*` ∪ `nostr.relays` keys) carries `SL-IDEN-003` key-disjointness")
hits["SPEC-03 (all names + relays) B"] = find("spec/SPEC-03-identity-and-custody.md", "ALL `nostr.names.*` values, and ALL `nostr.relays` map keys")
hits["SPEC-02 (names._ strictly)"] = find("spec/SPEC-02-ledger-and-names.md", "`SL-IDEN-003` key-disjointness across `owner_policy`, `link.*`, and `nostr`/`nostr.names._` strictly")
hits["PROFILE-artifact-v1 (names._ strictly)"] = find("profiles/PROFILE-artifact-v1.md", "NIP-05 disjointness strictly on `names._`")
hits["ADR-017 Decision (names._ strictly)"] = find("decisions/ADR-017-520-byte-name-value-budget-and-owner-policy-stability.md", "NIP-05 disjointness scoped strictly to `names._`")
for k, (n, l) in hits.items():
    if n:
        m = re.search(r"names\._` strictly|strictly on `names\._`|scoped strictly to `names\._`|nostr\.names\.\*` ∪|ALL `nostr\.names\.\*`", l)
        print(f"[{k}] line {n}: ...{l[max(0, m.start() - 160):m.end() + 120]}...")
    else:
        print(f"[{k}] NOT FOUND")

# vector pinning SPEC-03 behaviour
d = json.loads((ROOT / "vectors/security-conformance-01-wire-identity-origin.json").read_text("utf-8"))
case = next((c for c in d["cases"] if c["id"] == "d24-fix13-f10-nostr-other-shares-role-key-refuse"), None)
if case:
    nv = json.dumps(case, sort_keys=True)
    print(f"[vector] {case['id']}: runner={case['runner']} expected={case['expected_verdict']}/{case['expected_refusal']} note={case.get('note', '')[:160]!r}")
tier2_vec = 0
for shard in ("security-conformance-02-logs-contracts-spv.json",):
    d2 = json.loads((ROOT / "vectors" / shard).read_text("utf-8"))
    for c in d2["cases"]:
        if c["runner"] == "tier2_name_history" and '"names"' in json.dumps(c["inputs"]) and "disjoint" in (c.get("note", "") + c["id"]).lower():
            tier2_vec += 1
print(f"[vector] tier2_name_history cases exercising nostr.names disjointness: {tier2_vec}")

confirmed = bool(hits["SPEC-03 (all names + relays) A"][0] and (hits["SPEC-02 (names._ strictly)"][0] or hits["PROFILE-artifact-v1 (names._ strictly)"][0]))
print("RESULT: CONFIRMED" if confirmed else "RESULT: REFUTED")

#!/usr/bin/env python3
"""
LEDGER-07 — The only conformance vector for the D19-DEC-7D collision ban (`either_of_2` with a 2-of-2
BranchKeySpec on branch `a` == `arbiter_or_both`) is refused by a DIFFERENT rule (canonical pair ordering), so an
implementation that omits the ban passes every published vector while compiling two distinct ScriptPolicies to
the same P2WSH script.

CITATIONS
  * spec/SPEC-02-ledger-and-names.md:81   canonical order: `canonical_JCS(a) < canonical_JCS(b)` when either side
    is a BranchKeySpec object (a JSON string always sorts before a JSON object: 0x22 < 0x7b)
  * spec/SPEC-02-ledger-and-names.md:97   "forbidding `a` from being a 2-of-2 BranchKeySpec ... collides with
    arbiter_or_both ... -> CHAIN_SCRIPT_UNSUPPORTED"
  * vectors/ledger-scripts-and-opreturn.json:901-921  `either-of-2-2of2-branch-a-forbidden`: a = {"m":2,"pks":[p1,p2]},
    b = "<single key>"  -> already violates the ordering rule, independent of the ban
  * vectors/RUNNERS.md:17,234             advertise this vector as the test of "rejecting either_of_2(2-of-2, b)"
  * tools/seallink_ref.py:2310-2311 (ordering check, evaluated first), 2317-2319 (the ban)

WHAT THE POC SHOWS
  1. The published negative vector is refused even when branch `a` is changed to 1-of-2 (ban not applicable).
  2. The only shape where the ban is the deciding rule — a = 2-of-2 OBJECT, b = OBJECT with JCS(a) < JCS(b) — is
     refused by the reference, appears in NO file under vectors/, and without the ban compiles byte-for-byte to the
     `arbiter_or_both` witnessScript (ambiguous policy identity for the same on-chain script).
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path


def _repo_root() -> Path:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=None)
    a, _ = ap.parse_known_args()
    if a.repo:
        return Path(a.repo).resolve()
    p = Path(__file__).resolve()
    for cand in [p] + list(p.parents):
        if (cand / "tools" / "seallink_verifier.py").exists():
            return cand
    raise SystemExit("NOT REPRODUCED: repo root not found (pass --repo)")


ROOT = _repo_root()
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402


def comp(pol: dict) -> str:
    try:
        return "OK " + sl.compile_script_policy(pol)[1].hex()
    except ValueError as e:
        return "REFUSE " + str(e)


def main() -> int:
    vec = json.loads((ROOT / "vectors" / "ledger-scripts-and-opreturn.json").read_text())
    negs = vec["script_policies_negative"]
    neg = negs[0]
    pol = neg["policy"]
    jcs = sl._branch_spec_sort_key
    a, b = pol["keys"]["a"], pol["keys"]["b"]
    print(f"published negative vectors for ScriptPolicy compilation: {len(negs)} -> {[n['id'] for n in negs]}")
    print(f"  vector: a is {type(a).__name__} (m={a['m']}, n={len(a['pks'])}), b is {type(b).__name__}; canonical_JCS(a) < canonical_JCS(b)? {jcs(a) < jcs(b)}")
    r_pub = comp(pol)
    pol_1of2 = copy.deepcopy(pol)
    pol_1of2["keys"]["a"]["m"] = 1                       # 1-of-2 on branch a: D19-DEC-7D does not apply
    r_1of2 = comp(pol_1of2)
    print(f"  reference on the published vector            : {r_pub}")
    print(f"  same vector with a = 1-of-2 (ban irrelevant) : {r_1of2}   <- still refused => the vector exercises the ORDERING rule")

    ks = sorted(sl.compressed_pubkey(sl.deterministic_privkey(f"ledger-poc:col{i}")) for i in range(5))
    a2, b3 = {"m": 2, "pks": ks[0:2]}, {"m": 2, "pks": ks[2:5]}
    if jcs(a2) > jcs(b3):
        ks = ks[2:5] + ks[0:2]
        a2, b3 = {"m": 2, "pks": sorted(ks[3:5])}, {"m": 2, "pks": sorted(ks[0:3])}
    assert jcs(a2) < jcs(b3)
    ordered = {"kind": "branch", "template": "either_of_2", "keys": {"a": a2, "b": b3}}
    aob = {"kind": "branch", "template": "arbiter_or_both", "keys": {"a": a2["pks"][0], "b": a2["pks"][1], "arbiter": b3}}
    r_ordered, r_aob = comp(ordered), comp(aob)
    ws_without_ban = bytes([sl.OP_IF]) + sl._compile_branch_clause(a2) + bytes([sl.OP_ELSE]) + sl._compile_branch_clause(b3) + bytes([sl.OP_ENDIF])
    collide = r_aob == "OK " + ws_without_ban.hex()
    print(f"  canonically ordered either_of_2(a = 2-of-2 object, b = 2-of-3 object): {r_ordered}")
    print(f"  arbiter_or_both(a=p1, b=p2, arbiter = same 2-of-3)                   : {r_aob[:60]}...")
    print(f"  either_of_2 script as it would compile WITHOUT the ban == arbiter_or_both script: {collide}")

    def walk(o):
        if isinstance(o, dict):
            if o.get("kind") == "branch" and o.get("template") == "either_of_2" and isinstance(o.get("keys"), dict):
                aa, bb = o["keys"].get("a"), o["keys"].get("b")
                if isinstance(aa, dict) and aa.get("m") == 2 and len(aa.get("pks", [])) == 2 and bb is not None and jcs(aa) < jcs(bb):
                    yield o
            for v in o.values():
                yield from walk(v)
        elif isinstance(o, list):
            for v in o:
                yield from walk(v)

    hits = 0
    for f in sorted((ROOT / "vectors").glob("*.json")):
        hits += sum(1 for _ in walk(json.loads(f.read_text())))
    print(f"  occurrences of a canonically ordered either_of_2 with a = 2-of-2 in ALL vectors/*.json: {hits}")

    ok = (
        len(negs) == 1 and jcs(a) > jcs(b)
        and r_pub == "REFUSE CHAIN_SCRIPT_UNSUPPORTED" and r_1of2 == "REFUSE CHAIN_SCRIPT_UNSUPPORTED"
        and r_ordered == "REFUSE CHAIN_SCRIPT_UNSUPPORTED" and collide and hits == 0
    )
    if ok:
        print("CONFIRMED: the sole D19-DEC-7D negative vector is rejected by the pair-ordering rule (it stays rejected with a 1-of-2 branch a); the canonically ordered either_of_2(2-of-2, object) that really collides with arbiter_or_both is covered by no vector")
        return 0
    print("NOT REPRODUCED: vector/reference behaviour differs from the claim")
    return 1


if __name__ == "__main__":
    sys.exit(main())

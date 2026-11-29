#!/usr/bin/env python3
"""PoC: small prose <-> repo / registry drifts in the wire/identity slice (each one mechanically checked).

(1) "14 `schemas/*.schema.json`" (spec/SPEC-00-architecture.md:110, CONFORMANCE.md:15-17) vs 15 files matching that glob.
(2) SPEC-00 §5.1 item 6 (spec/SPEC-00-architecture.md:122) enumerates the `mti_v1` core without `hash160`, while
    registry/crypto-algorithms.json registers `hash160` with status `mti_v1`.
(3) CONFORMANCE.md:16 scopes the "Tier 1 Verifier" role to `SPEC-03` (§1–4) yet requires ALL vectors, which contain
    `module = "core"` cases for SPEC-03 §5 (auth-challenge / auth-upgrade) and §6 (owner-command).
(4) `rp_id` is called a "strict lowercase RFC-1035 multi-label DNS name" (spec/SPEC-01-wire-and-crypto.md:74,
    CONFORMANCE.md:34) but schemas/common.schema.json:81-86 (RpIdStr) and tools/seallink_ref.py:711 admit labels
    starting with a digit, including IPv4 literals, which RFC 1035 §2.3.1 (<label> ::= <letter> ...) forbids.
(5) registry/constraints.json `range.match_rule` bounds integer arguments to `0 <= arg <= 2^53-1`;
    tools/seallink_ref.py:2453-2460 match_predicate() accepts any non-bool int (the reference self-test at
    tools/seallink_ref.py:4478 even asserts acceptance of the int 2^64-1). Not reachable from wire (WIRE_NUMBER).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))

import seallink_ref as sl  # noqa: E402
import seallink_verifier as sv  # noqa: E402


def main() -> int:
    ok_all = True

    # (1)
    n_schemas = len(list((ROOT / "schemas").glob("*.schema.json")))
    s00 = (ROOT / "spec" / "SPEC-00-architecture.md").read_text(encoding="utf-8")
    conf = (ROOT / "CONFORMANCE.md").read_text(encoding="utf-8")
    claims = len(re.findall(r"14 `schemas/\*\.schema\.json`", s00 + conf))
    c1 = n_schemas == 15 and claims >= 2
    print(f"(1) files matching schemas/*.schema.json: {n_schemas}; prose occurrences of \"14 `schemas/*.schema.json`\": {claims} -> drift={c1}")
    ok_all &= c1

    # (2)
    reg = json.loads((ROOT / "registry" / "crypto-algorithms.json").read_text(encoding="utf-8"))
    mti = [a["id"] for a in reg["algorithms"] if a["status"] == "mti_v1"]
    line122 = s00.splitlines()[121]
    prose_list = re.search(r"cryptographic core \(([^)]*)\)", line122).group(1)
    prose_ids = re.findall(r"`([a-z0-9+.-]+)`", prose_list)
    missing = [a for a in mti if a not in prose_ids]
    c2 = missing == ["hash160"]
    print(f"(2) registry mti_v1 ids: {mti}")
    print(f"    SPEC-00:122 list   : {prose_ids}")
    print(f"    registered mti_v1 but absent from prose list: {missing} -> drift={c2}")
    ok_all &= c2

    # (3)
    row = next(l for l in conf.splitlines() if l.startswith("| **Tier 1 Verifier**"))
    scoped = "`SPEC-03` (§1–4)" in row and "All `vectors/*.json`" in row
    n_core = 0
    for name in ("security-conformance.json", "refusal-coverage-matrix.json"):
        doc = json.loads((ROOT / "vectors" / name).read_text(encoding="utf-8"))
        n_core += sum(1 for c in doc["cases"] if c["module"] == "core" and c["runner"] in ("auth_challenge", "auth_upgrade", "owner_command"))
    c3 = scoped and n_core > 0
    print(f"(3) CONFORMANCE.md Tier 1 row scopes SPEC-03 to §1–4 and requires all vectors: {scoped}; "
          f"module=core vectors for SPEC-03 §5/§6 runners (auth_challenge, auth_upgrade, owner_command): {n_core} -> drift={c3}")
    ok_all &= c3

    # (4)
    samples = ["1.2.3.4", "3com.example", "0.0"]
    schema_ok = {s: sv.validate_against_schema("schemas/common.schema.json#/$defs/RpIdStr", s) is None for s in samples}
    code_ok = {s: sl.is_valid_rp_id(s) for s in samples}
    rfc1035_label = re.compile(r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$")
    rfc_ok = {s: all(rfc1035_label.match(lbl) for lbl in s.split(".")) for s in samples}
    c4 = all(schema_ok.values()) and all(code_ok.values()) and not any(rfc_ok.values())
    print(f"(4) rp_id samples {samples}: schema RpIdStr={schema_ok} code={code_ok} strict RFC-1035 letter-first={rfc_ok} -> drift={c4}")
    ok_all &= c4

    # (5)
    creg = json.loads((ROOT / "registry" / "constraints.json").read_text(encoding="utf-8"))
    rule = next(p for p in creg["predicates"] if p["op"] == "range")["match_rule"]
    big = 2**64 - 1
    got = sl.match_predicate({"range": ["0", str(big)]}, big)
    c5 = "0 <= arg <= 2^53-1" in rule and got is True
    print(f"(5) registry range.match_rule contains '0 <= arg <= 2^53-1': {'0 <= arg <= 2^53-1' in rule}; "
          f"match_predicate(range[0,2^64-1], int 2^64-1) = {got} -> drift={c5} (unreachable from wire: integers > 2^53-1 refuse WIRE_NUMBER)")
    ok_all &= c5

    print()
    print("RESULT: CONFIRMED" if ok_all else "RESULT: NOT REPRODUCED")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())

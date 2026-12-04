#!/usr/bin/env python3
"""poc_opaque_journal_seeds.py - RUN-05: >100 gate verdicts depend on JournalSeed "durable index snapshot" members
whose record/key format is defined only by the reference implementation.

Evidence:
  * schemas/runner-contract.schema.json#/$defs/JournalSeed types closures / auth_nonces / sessions / log_heads /
    statement_heads / receipt_store as bare {"type":"object"} (nonces / migrations_applied: object | string[]).
  * vectors/RUNNERS.md §2.2 only *names* them ("optional pre-populated durable index snapshots (`closures`, ...)").
  * The key grammars used by the vectors (e.g. `role:CRED_ISSUER_CLOSED:<name>:<hex>:<n>:grant:<hex>`,
    `guardian_slot:<hex>:<hex>:<n>`, `contract:<hex>`, `credential:<hex>`, `<txid>:<vout>`) and value shapes
    (`cause` vs `reason`) occur in no spec, profile or schema.
  * Dropping the populated members changes the expected verdict of N published cases (reference runner).

Usage: python3 -B poc_opaque_journal_seeds.py [--repo PATH]
"""
from __future__ import annotations

import argparse
import collections
import copy
import glob
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPAQUE = ["closures", "nonces", "auth_nonces", "sessions", "manifest_heads", "log_heads", "statement_heads", "migrations_applied", "receipt_store"]


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("cannot locate repo root; pass --repo")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(HERE)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import build_refusal_matrix as rm  # noqa: E402
    import build_security_suite as sec  # noqa: E402

    js = json.loads((repo / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))["$defs"]["JournalSeed"]["properties"]
    print("JournalSeed member typing in schemas/runner-contract.schema.json:")
    for m in OPAQUE:
        print(f"   {m:20s} {json.dumps(js.get(m))[:120]}")
    md = (repo / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
    i = md.index("optional pre-populated durable index snapshots")
    print(f"vectors/RUNNERS.md: ...{md[i - 10:i + 120]}...")

    prose = "".join(Path(p).read_text(encoding="utf-8") for p in sorted(glob.glob(str(repo / "spec" / "*.md")) + glob.glob(str(repo / "profiles" / "*.md")))) + md
    schemas_txt = "".join(Path(p).read_text(encoding="utf-8") for p in glob.glob(str(repo / "schemas" / "*.json")))
    for g in ("role:CRED_ISSUER_CLOSED", "guardian_slot:", "contract:", "credential:"):
        print(f"   key prefix {g!r}: in spec/profiles/RUNNERS={g in prose} in schemas={g in schemas_txt}")

    def populated(j: dict, m: str) -> bool:
        v = j.get(m)
        if not v:
            return False
        return not (m == "manifest_heads" and isinstance(v, list))  # typed ManifestHeadSeed[] variant excluded

    def run(kind: str, case: dict):
        c = case
        if c.get("module") == "core" and "enabled_modules" not in c["inputs"]:
            c = {**c, "inputs": {**c["inputs"], "enabled_modules": ["core"]}}
        try:
            if kind == "matrix":
                got = rm.execute_matrix_case(c, require_jsonschema=True)
                return ("REFUSE" if got else "ADMIT", got)
            return sec.execute_security_case(c, require_jsonschema=True)
        except Exception as exc:  # noqa: BLE001
            return ("EXC", type(exc).__name__)

    with_opaque = 0
    dependent = []
    by_member = collections.Counter()
    key_shapes = collections.Counter()
    for kind, fn in (("matrix", "refusal-coverage-matrix.json"), ("security", "security-conformance.json")):
        for case in json.loads((repo / "vectors" / fn).read_text(encoding="utf-8"))["cases"]:
            j = case["inputs"].get("journal")
            if not isinstance(j, dict):
                continue
            members = [m for m in OPAQUE if populated(j, m)]
            if not members:
                continue
            with_opaque += 1
            exp = (case.get("expected_verdict", "REFUSE"), case.get("expected_refusal"))
            if run(kind, case) != exp:
                print("baseline mismatch", case.get("id") or case["code"])
                continue
            for m in members:
                if isinstance(j[m], dict):
                    for k in j[m]:
                        key_shapes[(m, re.sub(r"(?<![A-Z])\d+", "N", re.sub(r"[0-9a-f]{64}", "HEX", k))[:60])] += 1
            c2 = copy.deepcopy(case)
            for m in members:
                del c2["inputs"]["journal"][m]
            got = run(kind, c2)
            if got != exp:
                dependent.append((kind, case.get("id") or case["code"], case["runner"], members, exp, got))
                for m in members:
                    c3 = copy.deepcopy(case)
                    del c3["inputs"]["journal"][m]
                    if run(kind, c3) != exp:
                        by_member[m] += 1
    print(f"\ncases populating >=1 opaque snapshot member: {with_opaque}")
    print(f"cases whose expected (verdict, refusal) changes when those members are dropped: {len(dependent)} "
          f"(matrix {sum(d[0] == 'matrix' for d in dependent)}, security {sum(d[0] == 'security' for d in dependent)})")
    print("   by member:", dict(by_member))
    print("   by runner:", dict(collections.Counter(d[2] for d in dependent)))
    for d in dependent[:6]:
        print(f"   e.g. {d[0]}:{d[1]} ({d[2]}) {d[3]} expected {d[4]} -> without snapshot {d[5]}")
    print("   most common snapshot key shapes:", [f"{m}:{k}" for (m, k), _ in key_shapes.most_common(8)])
    if dependent:
        print(f"\nCONFIRMED: {len(dependent)} gate verdicts ({sum(d[0] == 'matrix' for d in dependent)} matrix + "
              f"{sum(d[0] == 'security' for d in dependent)} security) depend on JournalSeed snapshot members that the closed runner contract types "
              "as bare objects and whose key/record grammar exists only in tools/seallink_verifier.py.")
        return 0
    print("\nNOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())

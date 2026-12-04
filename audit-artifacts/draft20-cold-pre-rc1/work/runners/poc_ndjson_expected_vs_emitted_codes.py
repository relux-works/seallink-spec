#!/usr/bin/env python3
"""poc_ndjson_expected_vs_emitted_codes.py - RUN-02: for 18 rows of the gate NDJSON the reference prints ok=true with a
verdict/refusal_code that differs from the expected outcome recorded in the vector itself.

(a) constraints-and-schemas.json#negative_chainview_schema_fixtures (17): every fixture records
    "expected_refusal": "WIRE_MEMBER"; tools/speclint.py emits verdict=REFUSE, refusal_code="CHAIN_UNHEALTHY" (constant)
    with ok=true. SPEC-02 §2.2 gives per-field fail-closed codes instead (CHAIN_UNHEALTHY / CHAIN_CLOCK_ERROR /
    CHAIN_OBSERVATION_VOID / CHAIN_MISMATCH), and the reference's own check_chain_observation() on the same objects
    returns yet other codes. RUNNERS.md §5.3 does not mention this section at all.
(b) constraints-and-schemas.json#negative_semantic_fixtures/grant-terms-text-on-mechanical-mail records
    GRANT_TEXT_FORBIDDEN; RUNNERS.md §5.3 says the entry "tests the SPEC-06 §4 Step 11c ... GRANT_TEXT_FORBIDDEN check";
    the reference row is verdict=PASS, refusal_code="" with ok=true.

Usage: python3 -B poc_ndjson_expected_vs_emitted_codes.py [--repo PATH] [--reference NDJSON]
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("cannot locate repo root; pass --repo")


def grep(path: Path, needle: str, w: int = 110) -> tuple[int, str]:
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if needle in line:
            i = line.index(needle)
            return n, line[max(0, i - 20): i + len(needle) + w]
    return 0, ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--reference")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(HERE)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(repo / "tools"))
    import seallink_verifier as sv  # noqa: E402

    ref_path = Path(a.reference) if a.reference else HERE / "reference-speclint-emit.ndjson"
    ref = {(r["suite"], r["id"]): r for r in map(json.loads, ref_path.read_text(encoding="utf-8").splitlines())}
    cs = json.loads((repo / "vectors" / "constraints-and-schemas.json").read_text(encoding="utf-8"))
    runners = repo / "vectors" / "RUNNERS.md"
    spec02 = repo / "spec" / "SPEC-02-ledger-and-names.md"
    S = "constraints-and-schemas.json"

    print("== prose")
    for needle in ("ALL four fields are REQUIRED (omitted or non-conforming type fails closed `CHAIN_UNHEALTHY`)",
                   "are ALL REQUIRED (`CHAIN_CLOCK_ERROR` if omitted)",
                   "Missing bracket, `consistent != true`"):
        n, q = grep(spec02, needle)
        print(f"  spec/SPEC-02-ledger-and-names.md:{n}: ...{q}...")
    n, q = grep(runners, "### 5.3")
    sec53 = runners.read_text(encoding="utf-8").split("### 5.3", 1)[1].split("---", 1)[0]
    print(f"  vectors/RUNNERS.md:{n}: §5.3 mentions negative_chainview_schema_fixtures: {'negative_chainview_schema_fixtures' in sec53}")
    n2, q2 = grep(runners, "tests the `SPEC-06 §4 Step 11c`", 80)
    print(f"  vectors/RUNNERS.md:{n2}: ...{q2}...")

    print("\n== (a) negative_chainview_schema_fixtures: vector expected | reference NDJSON row | reference check_chain_observation()")
    v = sv.Tier1Verifier()
    mism_a = 0
    codes_obs = collections.Counter()
    for fx in cs["negative_chainview_schema_fixtures"]:
        row = ref.get((S, f"negative_chainview_schema_fixtures#{fx['id']}"))
        try:
            obs = v.check_chain_observation(sv.ChainView(fx["object"]), risk_class=1) or "ADMIT(None)"
        except Exception as exc:  # the runtime ChainView may not even accept the object
            obs = f"EXC {type(exc).__name__}"
        codes_obs[obs] += 1
        diff = row is not None and row["ok"] is True and row["refusal_code"] != fx["expected_refusal"]
        mism_a += diff
        print(f"  {fx['id']:46s} vector={fx['expected_refusal']:12s} ndjson={row['verdict']}/{row['refusal_code']:16s} ok={row['ok']}  check_chain_observation={obs}")
    print(f"  -> {mism_a}/{len(cs['negative_chainview_schema_fixtures'])} rows: ok=true although refusal_code != vector expected_refusal; "
          f"reference runtime codes on the same objects: {dict(codes_obs)}")

    print("\n== (b) negative_semantic_fixtures with stage=post_wire_mechanical_check")
    mism_b = 0
    for fx in cs["negative_semantic_fixtures"]:
        if fx.get("stage") != "post_wire_mechanical_check":
            continue
        row = ref[(S, f"negative_semantic_fixtures#{fx['id']}")]
        mism_b += row["ok"] is True and row["refusal_code"] != fx["expected_refusal"]
        print(f"  {fx['id']}: vector expected_refusal={fx['expected_refusal']} | ndjson verdict={row['verdict']} refusal_code={row['refusal_code']!r} ok={row['ok']}")

    if mism_a == len(cs["negative_chainview_schema_fixtures"]) and mism_b == 1:
        print(f"\nCONFIRMED: {mism_a + mism_b} gate NDJSON rows are ok=true with a refusal_code different from the vector's own expected_refusal "
              f"(17x WIRE_MEMBER->CHAIN_UNHEALTHY, GRANT_TEXT_FORBIDDEN->PASS/''); SPEC-02 §2.2 and the reference runtime give still other codes, "
              "so no document-faithful implementation can emit these rows.")
        return 0
    print("\nNOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())

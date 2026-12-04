#!/usr/bin/env python3
"""poc_ndjson_contract_gaps.py - RUN-01: the canonical NDJSON contract (vectors/RUNNERS.md §7, the v1.0.0-rc1
Go+Rust gate) cannot be reproduced from the documents.

Evidence produced (read-only, offline):
  1. RUNNERS.md §7.2 prescribes `id = case["id"]` for BOTH runner suites, while the closed
     runner-contract `MatrixCase` has no `id` member (additionalProperties:false) and no matrix case has one.
  2. Two of the three rows of the §7.3 "Normative Sample Output" do not exist in the reference NDJSON.
  3. A zero-logic "oracle echo" (ndjson_oracle_echo.py, same directory) that walks the 9 suites exactly as
     RUNNERS.md §5-§7 describe and prints the vector's *expected* outcome misses N of 2857 reference rows;
     the same echo with the speclint.py-only conventions reproduces the reference sha256 byte-for-byte.
  4. §7.1 says refusal_code is the observed registered code "when refused", yet the reference has
     verdict=REFUSE rows with refusal_code "" (predicate_matches with expected=false).
  5. §5.2 lists `cpfp_anchor` as a test section; the reference emits no row for it.
  6. §6.2/§6.3 enumerate trace content, but the reference row sets (8 and 9 rows) are not derivable.

Usage: python3 -B poc_ndjson_contract_gaps.py [--repo PATH] [--reference NDJSON]
Exit 0 + CONFIRMED when the defect reproduces; exit 1 + NOT REPRODUCED otherwise.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ndjson_oracle_echo as echo  # noqa: E402  (same directory; no protocol logic)


def find_repo(start: Path) -> Path:
    for p in [start, *start.parents]:
        if (p / "tools" / "seallink_verifier.py").is_file():
            return p
    raise SystemExit("cannot locate repo root; pass --repo")


def grep(path: Path, needle: str) -> tuple[int, str]:
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if needle in line:
            i = line.index(needle)
            return n, line[max(0, i - 90): i + len(needle) + 90]
    return 0, ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo")
    ap.add_argument("--reference", help="reference NDJSON (default: reference-speclint-emit.ndjson next to this file)")
    a = ap.parse_args()
    repo = Path(a.repo).resolve() if a.repo else find_repo(HERE)
    ref_path = Path(a.reference) if a.reference else HERE / "reference-speclint-emit.ndjson"
    ref = ref_path.read_bytes()
    ref_rows = [json.loads(x) for x in ref.decode("utf-8").splitlines()]
    runners = repo / "vectors" / "RUNNERS.md"
    vectors = {s: json.loads((repo / "vectors" / s).read_text(encoding="utf-8")) for s in echo.SUITES}
    print(f"reference NDJSON {ref_path.name}: {len(ref_rows)} rows sha256={hashlib.sha256(ref).hexdigest()}")

    # 1. matrix row id
    ln, q = grep(runners, 'id = case["id"]')
    print(f"\n[1] vectors/RUNNERS.md:{ln}: ...{q}...")
    rc = json.loads((repo / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
    mc = rc["$defs"]["MatrixCase"]
    matrix = vectors["refusal-coverage-matrix.json"]["cases"]
    no_id_schema = mc.get("additionalProperties") is False and "id" not in mc["properties"]
    no_id_cases = sum("id" not in c for c in matrix)
    ref_matrix_ids = [r["id"] for r in ref_rows if r["suite"] == "refusal-coverage-matrix.json"]
    print(f"    schemas/runner-contract.schema.json#/$defs/MatrixCase: additionalProperties=false, properties={sorted(mc['properties'])}")
    print(f"    matrix cases without `id`: {no_id_cases}/{len(matrix)}; reference row ids = case['code'] for "
          f"{sum(r == c['code'] for r, c in zip(ref_matrix_ids, matrix))}/{len(matrix)} rows (e.g. {ref_matrix_ids[:2]})")

    # 2. §7.3 samples
    samples = [ln_ for ln_ in runners.read_text(encoding="utf-8").split("### 7.3", 1)[1].splitlines() if ln_.startswith('{"id"')]
    ref_lines = set(ref.decode("utf-8").splitlines())
    absent = [s for s in samples if s not in ref_lines]
    print(f"\n[2] §7.3 'Normative Sample Output': {len(samples)} rows, {len(absent)} absent from the reference:")
    for s in samples:
        print(f"    {'ABSENT ' if s in absent else 'present'} {s}")

    # 3. oracle echo, document-only vs speclint conventions
    doc_rows, res_rows = echo.emit_doc(vectors), echo.emit_resolved(vectors)
    doc_b, res_b = echo.encode(doc_rows), echo.encode(res_rows)
    doc_set = {(r["suite"], r["id"], r["verdict"], r["refusal_code"]) for r in doc_rows}
    missing = [r for r in ref_rows if (r["suite"], r["id"], r["verdict"], r["refusal_code"]) not in doc_set]
    per_gap: dict[str, int] = {}
    for r in missing:
        g = echo.classify(r, {}, vectors) or "G??"
        per_gap[g] = per_gap.get(g, 0) + 1
    # rows whose bytes would be right if the order were right (same suite,id,verdict,code)
    print(f"\n[3] document-only echo: {len(doc_rows)} rows sha256={hashlib.sha256(doc_b).hexdigest()[:16]}... "
          f"byte-identical={doc_b == ref}; reference rows not reproduced: {len(missing)}/{len(ref_rows)}")
    for g in sorted(per_gap):
        print(f"    {g}: {per_gap[g]:4d}  {echo.GAPS.get(g, '')[:150]}")
    print(f"    echo + speclint-only conventions: sha256={hashlib.sha256(res_b).hexdigest()[:16]}... byte-identical={res_b == ref}")
    suites_ok = [s for s in echo.SUITES if [r for r in doc_rows if r['suite'] == s] == [r for r in ref_rows if r['suite'] == s]]
    print(f"    suites reproduced exactly by the document-only reading: {suites_ok}")

    # 4. REFUSE with empty refusal_code
    ln4, q4 = grep(runners, "exact observed registered refusal code")
    refuse_empty = [r["id"] for r in ref_rows if r["verdict"] == "REFUSE" and r["refusal_code"] == ""]
    print(f"\n[4] vectors/RUNNERS.md:{ln4}: ...{q4}...")
    print(f"    reference rows with verdict=REFUSE and refusal_code=\"\": {len(refuse_empty)} e.g. {refuse_empty[:3]}")

    # 5. cpfp_anchor
    ln5, q5 = grep(runners, "- `cpfp_anchor`")
    cpfp_rows = [r for r in ref_rows if r["id"].startswith("cpfp_anchor")]
    print(f"\n[5] vectors/RUNNERS.md:{ln5}: ...{q5[:120]}...  -> reference rows for cpfp_anchor: {len(cpfp_rows)}")

    # 6. trace row sets
    for t, n_doc_items in (("trace-02-guardian-succession-assent.json", "§6.2"), ("trace-03-delegation-pool-single-use.json", "§6.3")):
        rr = [r for r in ref_rows if r["suite"] == t]
        dd = [r for r in doc_rows if r["suite"] == t]
        print(f"\n[6] {t}: reference {len(rr)} rows {[r['verdict'] + '/' + (r['refusal_code'] or '-') for r in rr]}")
        print(f"    a reading of {n_doc_items} yields {len(dd)} rows {[r['verdict'] + '/' + (r['refusal_code'] or '-') for r in dd]}")
    ln6, q6 = grep(runners, "For each step in `steps[]`: apply `chain_patch` (if present), run `verify_invocation`")
    t1 = vectors["trace-01-mail-offline-revoke.json"]["steps"]
    no_inv = [s.get("step") for s in t1 if "invocation" not in s]
    print(f"    vectors/RUNNERS.md:{ln6}: §6.1 says every trace-01 step runs verify_invocation; steps without an invocation: {no_inv} "
          f"(keys: {sorted(k for k in t1[no_inv[0] - 1]) if no_inv else []})")

    ok = (doc_b != ref and res_b == ref and no_id_schema and no_id_cases == len(matrix) and len(absent) >= 1
          and len(missing) > 0 and refuse_empty and not cpfp_rows)
    if ok:
        print(f"\nCONFIRMED: RUNNERS.md §7 cannot be reproduced from the documents - a literal reading misses {len(missing)}/{len(ref_rows)} "
              f"reference rows, §7.2 names an `id` the closed MatrixCase forbids, {len(absent)}/{len(samples)} 'normative sample' rows are absent, "
              f"and {len(refuse_empty)} REFUSE rows carry an empty refusal_code; only speclint.py's conventions reproduce sha256 {hashlib.sha256(ref).hexdigest()[:16]}...")
        return 0
    print("\nNOT REPRODUCED: document-only reading matches or reference changed")
    return 1


if __name__ == "__main__":
    sys.exit(main())

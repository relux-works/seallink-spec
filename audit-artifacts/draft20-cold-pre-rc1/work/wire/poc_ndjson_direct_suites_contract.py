#!/usr/bin/env python3
"""poc_ndjson_direct_suites_contract — the canonical NDJSON rows of the two wire-slice direct suites
(vectors/wire-jcs-and-hashes.json, vectors/constraints-and-schemas.json) cannot be derived from vectors/RUNNERS.md
§5.1/§5.3/§7 + the vector files; the reference (tools/speclint.py) hard-codes outcomes that contradict the vectors.

Mechanical checks (all read-only):
  [1] negative_chainview_schema_fixtures: all 17 fixtures say expected_refusal "WIRE_MEMBER"; speclint emits
      refusal_code "CHAIN_UNHEALTHY" (literal) with ok=true.
  [2] negative_semantic_fixtures "grant-terms-text-on-mechanical-mail" expects GRANT_TEXT_FORBIDDEN and RUNNERS §5.3 says it
      tests the SPEC-06 Step 11c check; speclint never runs that check and emits verdict PASS / refusal_code "".
  [3] predicate_narrowing false -> literal "GRANT_CHILD_WIDER"; predicate_matches false -> verdict REFUSE with refusal_code ""
      (RUNNERS §7.1: refusal_code is the "exact observed registered refusal code ... when refused").
  [4] RUNNERS §7.2 row ids are "<section>#<vector_id_or_index>" over TOP-LEVEL sections; speclint emits nested ids
      ("artifact_and_log_primitives.<sub>#..", "negative_signaturesets#.." which is not a top-level key).
  [5] RUNNERS §5.1/§5.3 do not mention 4 top-level sections that produce NDJSON rows.
Optionally pass --ndjson PATH (output of `tools/speclint.py --require-jsonschema --vectors-only --emit-ndjson PATH`)
to print the actual rows.

Usage: python3 -B poc_ndjson_direct_suites_contract.py [--repo PATH] [--ndjson PATH]
"""
import sys

sys.dont_write_bytecode = True
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from wirelib import REPO  # noqa: E402


def lines_with(path, needle):
    out = []
    for i, line in enumerate(open(os.path.join(REPO, path), encoding="utf-8"), 1):
        if needle in line:
            out.append((i, line.strip()))
    return out


def main():
    print(f"repo: {REPO}")
    hits = 0
    cs = json.load(open(os.path.join(REPO, "vectors/constraints-and-schemas.json"), encoding="utf-8"))
    wj = json.load(open(os.path.join(REPO, "vectors/wire-jcs-and-hashes.json"), encoding="utf-8"))
    runners = open(os.path.join(REPO, "vectors/RUNNERS.md"), encoding="utf-8").read()

    exp = {e["expected_refusal"] for e in cs["negative_chainview_schema_fixtures"]}
    lit = lines_with("tools/speclint.py", '"CHAIN_UNHEALTHY" if ok_ncv else ""')
    print(f"[1] negative_chainview_schema_fixtures: {len(cs['negative_chainview_schema_fixtures'])} fixtures, expected_refusal values {sorted(exp)}")
    for i, s in lit:
        print(f"    tools/speclint.py:{i}: {s[:200]}")
    if exp == {"WIRE_MEMBER"} and lit:
        hits += 1

    gt = [e for e in cs["negative_semantic_fixtures"] if e.get("stage") == "post_wire_mechanical_check"]
    l2 = lines_with("tools/speclint.py", "Wire-valid; text ban enforced at Step 11c")
    r2 = [ln for ln in runners.splitlines() if "post_wire_mechanical_check" in ln]
    print(f"[2] post_wire_mechanical_check fixtures: {[(e['id'], e['expected_refusal']) for e in gt]}")
    for i, s in l2:
        print(f"    tools/speclint.py:{i}: {s[:160]}  (row emitted as PASS / '' when wire-valid)")
    if r2:
        print(f"    vectors/RUNNERS.md: ...{r2[0][r2[0].find('Any entry tagged'):][:200]}...")
    if gt and l2:
        hits += 1

    l3a = lines_with("tools/speclint.py", '"" if got_pn else "GRANT_CHILD_WIDER"')
    l3b = lines_with("tools/speclint.py", 'f"predicate_matches#{c[\'id\']}", ok_pm, "PASS" if got_pm else "REFUSE")')
    r3 = [ln for ln in runners.splitlines() if ln.strip().startswith("- `refusal_code`")]
    print("[3] predicate rows:")
    for i, s in l3a + l3b:
        print(f"    tools/speclint.py:{i}: {s[:200]}")
    if r3:
        print(f"    vectors/RUNNERS.md: {r3[0][:230]}")
    if l3a and l3b:
        hits += 1

    r4 = [ln for ln in runners.splitlines() if "Iterate top-level test sections in sorted key order" in ln]
    l4 = lines_with("tools/speclint.py", 'f"negative_signaturesets#')
    print(f"[4] RUNNERS §7.2: {r4[0].strip()[:260] if r4 else '?'}")
    print(f"    top-level keys of wire-jcs-and-hashes.json: {sorted(wj)}")
    for i, s in l4:
        print(f"    tools/speclint.py:{i}: {s[:120]}  ('negative_signaturesets' is nested in three_hashes_and_signatureset)")
    if r4 and l4 and "negative_signaturesets" not in wj:
        hits += 1

    sec51 = runners[runners.find("### 5.1"):runners.find("### 5.2")]
    sec53 = runners[runners.find("### 5.3"):runners.find("## 6.")]
    miss = [k for k in wj if isinstance(wj[k], (list, dict)) and f"`{k}" not in sec51]
    miss += [k for k in cs if isinstance(cs[k], (list, dict)) and f"`{k}" not in sec53]
    print(f"[5] sections with NDJSON rows that RUNNERS §5.1/§5.3 never describe: {miss}")
    if miss:
        hits += 1

    if "--ndjson" in sys.argv:
        p = sys.argv[sys.argv.index("--ndjson") + 1]
        rows = [json.loads(x) for x in open(p, encoding="utf-8")]
        pick = [r for r in rows if r["suite"] in ("constraints-and-schemas.json", "wire-jcs-and-hashes.json") and (
            r["id"].startswith("negative_chainview_schema_fixtures#chainview-missing-txindex")
            or r["id"].startswith("negative_semantic_fixtures#grant-terms-text")
            or r["id"] in ("predicate_matches#eq-str-mismatch",) or re.match(r"predicate_(matches|narrowing)#", r["id"]) and r["verdict"] == "REFUSE"
            or r["id"].startswith("negative_signaturesets#sigset-5-of-2") or r["id"].startswith("artifact_and_log_primitives.log_id_golden"))]
        print(f"    NDJSON rows from {p} (first 8 matching):")
        for r in pick[:8]:
            print("     ", json.dumps(r, separators=(",", ":"), sort_keys=True))
    if hits >= 4:
        print(f"CONFIRMED: {hits}/5 checks show canonical NDJSON rows of the direct wire suites are fixed by tools/speclint.py literals that the "
              f"vectors/RUNNERS.md contract does not state and partly contradicts (WIRE_MEMBER fixtures emitted as CHAIN_UNHEALTHY, a "
              f"GRANT_TEXT_FORBIDDEN fixture emitted as PASS)")
        return 0
    print(f"NOT REPRODUCED: only {hits}/5 checks hold")
    return 1


if __name__ == "__main__":
    sys.exit(main())

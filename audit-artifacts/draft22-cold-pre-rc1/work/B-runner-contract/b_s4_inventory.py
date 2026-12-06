#!/usr/bin/env python3
"""Task 1: mechanical RUNNERS.md §4 <-> runner-contract schema <-> vectors key parity (top-level `inputs`).

For every (suite, runner):
  U  = keys used in vector `inputs` (with case counts)
  Dr = RUNNERS §4 Required column for that suite, Do = Optional column
  Sr = schema per-runner `inputs.required`, Sp = schema per-runner `inputs.properties`
Reports: runner-name set parity; omitted (U - Dr - Do); phantom-unused (Dr|Do never used in that suite);
phantom-rejected (Dr|Do - Sp); schema-only (Sp - Dr - Do); required drift (Dr vs Sr; Dr keys absent in vectors).
Writes b_s4_inventory.json. Run from repo root with the venv python.
"""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    md = B.parse_s4()
    claims = B.s4_header_claims()
    rc = B.load(B.RC_SCHEMA)
    sch = {"matrix": B.schema_runner_branches(rc, "MatrixCase"),
           "security": B.schema_runner_branches(rc, "SecurityCase")}
    enum = {"matrix": set(rc["$defs"]["MatrixCase"]["properties"]["runner"]["enum"]),
            "security": set(rc["$defs"]["SecurityCase"]["properties"]["runner"]["enum"])}
    uses = {}
    case_keysets = {}
    for suite, path in (("matrix", B.MAT), ("security", B.SEC)):
        d = B.load(path)
        per = collections.defaultdict(collections.Counter)
        ks = collections.defaultdict(list)
        for c in d["cases"]:
            r = c["runner"]
            per[r]["__cases__"] += 1
            for k in c["inputs"]:
                per[r][k] += 1
            ks[r].append((c.get("id") or c.get("code"), set(c["inputs"])))
        uses[suite] = per
        case_keysets[suite] = ks
        del d
    rep = {"claims": claims}
    # ---- runner name sets
    names = {}
    for s in ("matrix", "security"):
        md_s = {r for r, v in md.items() if s in v["suites"]}
        names[s] = {
            "md": len(md_s), "schema_enum": len(enum[s]), "schema_branches": len(sch[s]), "vectors": len(uses[s]),
            "md_minus_enum": sorted(md_s - enum[s]), "enum_minus_md": sorted(enum[s] - md_s),
            "md_minus_vectors": sorted(md_s - set(uses[s])), "vectors_minus_md": sorted(set(uses[s]) - md_s),
            "enum_minus_branches": sorted(enum[s] - set(sch[s])), "branches_minus_enum": sorted(set(sch[s]) - enum[s]),
        }
    sec_counts = collections.Counter(v["section"] for v in md.values())
    names["section_counts"] = {k: {"rows": sec_counts.get(k, 0), "claimed": claims.get(k, {}).get("count")}
                               for k in sorted(sec_counts)}
    rep["runner_names"] = names
    # ---- keys
    rows = []
    totals = collections.Counter()
    for s in ("matrix", "security"):
        for r in sorted(set(uses[s]) | {x for x, v in md.items() if s in v["suites"]}):
            U = {k: n for k, n in uses[s].get(r, {}).items() if k != "__cases__"}
            ncases = uses[s].get(r, {}).get("__cases__", 0)
            m = md.get(r)
            if m is None:
                rows.append({"suite": s, "runner": r, "undocumented_runner": True})
                continue
            Dr, Do = m["req"][s], m["opt"]
            D = Dr | Do
            br = sch[s].get(r, {})
            Sr = set(br.get("required", []))
            Sp = set(br.get("properties", {}))
            closed = br.get("additionalProperties") is False
            omitted = {k: U[k] for k in sorted(set(U) - D)}
            phantom_unused = sorted(D - set(U))
            phantom_rejected = sorted(D - Sp) if closed else []
            schema_only = sorted(Sp - D)
            # required analysis
            req_absent = collections.Counter()
            ex = {}
            for cid, keys in case_keysets[s].get(r, []):
                for k in Dr:
                    if k not in keys:
                        req_absent[k] += 1
                        ex.setdefault(k, cid)
            row = {
                "suite": s, "runner": r, "line": m["line"], "cases": ncases, "closed_schema": closed,
                "omitted_used_undocumented": omitted,
                "phantom_documented_unused_in_suite": phantom_unused,
                "phantom_documented_rejected_by_schema": phantom_rejected,
                "schema_allows_undocumented": schema_only,
                "md_required_not_schema_required": sorted(Dr - Sr),
                "schema_required_not_md_required": sorted(Sr - Dr),
                "md_required_absent_in_vectors": {k: [n, ex[k]] for k, n in req_absent.items()},
                "schema_composition": [k for k in ("oneOf", "anyOf", "allOf", "if", "dependentRequired", "not") if k in br],
            }
            for k in ("omitted_used_undocumented", "phantom_documented_rejected_by_schema", "schema_allows_undocumented",
                      "md_required_not_schema_required", "schema_required_not_md_required", "md_required_absent_in_vectors"):
                if row[k]:
                    totals[k] += len(row[k])
            totals["phantom_documented_unused_in_suite"] += len(phantom_unused)
            rows.append(row)
    # phantom across both suites for Both-runners
    both_unused = []
    for r, m in md.items():
        used_any = set()
        for s in m["suites"]:
            used_any |= set(k for k in uses[s].get(r, {}) if k != "__cases__")
        D = m["opt"] | m["req"]["matrix"] | m["req"]["security"]
        un = sorted(D - used_any)
        if un:
            both_unused.append({"runner": r, "line": m["line"], "documented_never_used_any_suite": un})
    rep["documented_never_used_any_suite"] = both_unused
    rep["rows"] = rows
    rep["totals"] = dict(totals)
    rep["ambiguous_required_columns"] = {r: v["ambiguous"] for r, v in md.items() if v["ambiguous"]}
    with open(os.path.join(HERE, "b_s4_inventory.json"), "w", encoding="utf-8") as f:
        json.dump(rep, f, indent=1, sort_keys=True)
    # ---- print summary
    print("runner names:", json.dumps(names, sort_keys=True))
    print("totals:", json.dumps(dict(totals), sort_keys=True))
    for row in rows:
        flags = {k: row[k] for k in ("omitted_used_undocumented", "phantom_documented_rejected_by_schema",
                                      "schema_allows_undocumented", "md_required_not_schema_required",
                                      "schema_required_not_md_required", "md_required_absent_in_vectors")
                 if row.get(k)}
        if flags or row.get("undocumented_runner"):
            print(row["suite"], row["runner"], "line", row.get("line"), json.dumps(flags, sort_keys=True))
    print("documented never used in any suite:")
    for x in both_unused:
        print("  ", x["runner"], x["line"], x["documented_never_used_any_suite"])
    print("ambiguous:", rep["ambiguous_required_columns"])


if __name__ == "__main__":
    main()

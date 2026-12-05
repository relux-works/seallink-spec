#!/usr/bin/env python3
"""Slice C, out-of-slice observations found while cross-checking ADRs (corpus-side / published-evidence defects).

  X-01  SPEC-06:212 cites `schemas/invocation.schema.json#/$defs/ClosureCause`, which does not exist
        (the closure-cause enum is inline at $defs/JournalEntry kind="closure" body.cause). Only dangling
        `*.schema.json#/$defs/X` pointer among all 1,479 pointer occurrences in the normative corpus (xref_check.py X4b).
  X-02  SPEC-00:103 summarizes the 0x14 log design as "4-site stateful catch-up", while the owning SPEC-05:195 says
        "ALL 5" head/handover sites (adds AbsentNotaryProof) and PROFILE-artifact-v1 says "5-site" three times.
  X-03  conformance/traces-regtest/README.md:3 still describes the draft.20 run (108 verdicts, 75 txs, tip 1320,
        1353.94 s) while the shipped observed-traces.json is the draft.21 run (110 verdicts + 4 offline checks,
        78 decoded txs, tip 1374, 1513.36 s) and CHANGELOG.md:7 publishes the draft.21 numbers.

Run from repo root. Ends with one RESULT line. Exit: 0 all confirmed, 1 otherwise, 2 error.
"""
import json
import sys


def line(p, n):
    with open(p, encoding="utf-8") as f:
        return f.read().split("\n")[n - 1]


def main():
    res = {}
    # X-01
    q = "`schemas/invocation.schema.json#/$defs/ClosureCause`"
    inv = json.load(open("schemas/invocation.schema.json", encoding="utf-8"))
    inline = [v["properties"]["body"]["properties"]["cause"]["enum"] for v in inv["$defs"]["JournalEntry"].get("oneOf", [])
              if v.get("properties", {}).get("kind", {}).get("const") == "closure"]
    res["X-01"] = q in line("spec/SPEC-06-grants-and-delegation.md", 212) and "ClosureCause" not in inv["$defs"] and bool(inline)
    print(f"[X-01] SPEC-06:212 cites {q}; $defs has ClosureCause: {'ClosureCause' in inv['$defs']}; inline enum at JournalEntry(kind=closure).body.cause: {inline[0] if inline else None}")
    # X-02
    a = "4-site stateful catch-up" in line("spec/SPEC-00-architecture.md", 103)
    b = "across **ALL 5** head/handover sites (`LogCtx`, `PredecessorTerminalCheckpoint`, `NotarizationTicketEntry`, `AbsentNotaryProof`, and `ArtifactTicket` `release_*`)" in line("spec/SPEC-05-contracts-and-credentials.md", 195)
    c = all("5-site stateful catch-up" in line("profiles/PROFILE-artifact-v1.md", n) for n in (31, 35, 38))
    res["X-02"] = a and b and c
    print(f"[X-02] SPEC-00:103 '4-site stateful catch-up': {a}; SPEC-05:195 'ALL 5 ... AbsentNotaryProof': {b}; PROFILE-artifact-v1:31/35/38 '5-site': {c}")
    # X-03
    r = line("conformance/traces-regtest/README.md", 3)
    stale = all(s in r for s in ("`v1.0.0-draft.20`", "**108 live cold-observed `Tier1Verifier` verdicts**", "`75` transactions",
                                 "`final_tip_height: 1320`", "`elapsed_seconds: 1353.94`"))
    d = json.load(open("conformance/traces-regtest/observed-traces.json", encoding="utf-8"))
    verdicts = sum(len(v["verdicts"]) for k, v in d.items() if k.startswith("trace_") and isinstance(v.get("verdicts"), dict))
    txs = sum(d["live_opreturn_action_counts"].values())
    ev = (d["spec_version"], verdicts, txs, d["final_tip_height"], d["elapsed_seconds"])
    ch = "(**`110` live cold-observed verdicts** + **`4` offline supplementary checks**" in line("CHANGELOG.md", 7)
    res["X-03"] = stale and ev == ("1.0.0-draft.21", 110, 78, 1374, 1513.36) and ch
    print(f"[X-03] traces README:3 still draft.20 (108 / 75 / 1320 / 1353.94): {stale}; observed-traces.json {ev}; CHANGELOG.md:7 publishes 110: {ch}")
    for k, v in sorted(res.items()):
        print(f"   {k}: {'CONFIRMED' if v else 'NOT-CONFIRMED'}")
    if all(res.values()):
        print("RESULT: CONFIRMED 3/3 out-of-slice corpus/evidence inconsistencies (X-01 dangling $defs pointer, X-02 SPEC-00 4-site vs 5-site, X-03 stale traces README)")
        return 0
    print(f"RESULT: NOT-CONFIRMED {sorted(k for k, v in res.items() if not v)}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"ERROR: {type(e).__name__}: {e}")
        print("RESULT: NOT-CONFIRMED error while running PoC")
        sys.exit(2)

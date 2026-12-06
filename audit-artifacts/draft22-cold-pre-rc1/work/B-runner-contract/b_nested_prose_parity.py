#!/usr/bin/env python3
"""Recursive §2.2/§3.1 parity: member names RUNNERS prose documents for each nested harness ABI object vs the
closed schema `$defs` properties/required vs the members the vectors actually use (schema-guided walk census in
b_def_usage.json, produced by b_def_usage.py; re-run that first if missing).
Prose fragments are cut from RUNNERS.md by exact anchors and every backticked identifier is taken as a member name.
Run from repo root with the venv python.
"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def frag(line_no, start, end=None, lines=None):
    ln = lines[line_no - 1]
    i = ln.index(start) + len(start)
    j = ln.index(end, i) if end else len(ln)
    return ln[i:j]


def names(s):
    out = []
    for t in re.findall(r"`([^`]+)`", s):
        t = t.strip().rstrip("[]").rstrip("?")
        if re.fullmatch(r"[a-z_][a-z0-9_]*", t):
            out.append(t)
    return out


def main():
    L = B.runners_lines()
    rc = B.load(B.RC_SCHEMA)
    u = json.load(open(os.path.join(HERE, "b_def_usage.json"), encoding="utf-8"))
    ln91 = B.find_line("  - Core header:", L)
    ln_idx = B.find_line("  - Closed durable snapshot indices:", L)
    ln104 = B.find_line("- **`LogCtx` (`inputs.log_ctx`):**", L)
    assert ln91 < ln104
    ln107 = B.find_line("optional `manifests` (map", L)
    ln106 = B.find_line("- `grants`: either a list", L)
    ln109 = B.find_line("- `name` & `key` (or `pin: NamePin`)", L)
    s31 = B.find_line("### 3.1 `OriginBundle` Key Contract", L)
    s32 = B.find_line("### 3.2 `forbid_ward`", L)
    ext = re.search(r"`external_witness` \(`\{([^}]*)\}`\)", L[ln91 - 1]).group(1)
    rec = re.search(r"`recovery_epoch_cutoff` \(`\{([^}]*)\}`\)", L[ln91 - 1]).group(1)
    prose = {
        "JournalSeed": names(frag(ln91, "Core header:", ". **`pos >= 1`", L).split("(`{journal_id")[0]
                             + "`recovery_epoch_cutoff`, `initial_entries`")
                       + sum((names(L[i - 1].split(":", 1)[0]) for i in range(ln_idx + 1, ln104)), []),
        "ExternalWitness": [x.strip().rstrip("?") for x in ext.split(",")],
        "recovery_epoch_cutoff": [x.strip() for x in rec.split(",")],
        "LogCtx": [m for m in re.findall(r"`([a-z_]+)` \(`", frag(ln104, "all sub-objects", ", with `dependentRequired`", L))],
        "Bundle": names(L[ln106 - 1].split(":")[0]) + [n for n in names(L[ln107 - 1])
                                                       if n not in ("txid", "batch_proof", "index_str")],
        "ExecutorCfg": [n for n in names(L[ln109 - 1].replace("`pin: NamePin`", "`pin`")) if n not in ("int",)],
        "OriginBundle": sum((names(L[i - 1].split(":")[0]) for i in range(s31 + 2, s32 - 1) if L[i - 1].startswith("- ")), []),
    }
    # JournalSeed: header list + index bullet heads; drop non-member tokens
    drop = {"null", "c", "genesis_hex", "true"}
    prose["JournalSeed"] = sorted({n for n in prose["JournalSeed"] if n not in drop and not n.startswith("c(")})
    schema_of = {"JournalSeed": rc["$defs"]["JournalSeed"], "ExternalWitness": rc["$defs"]["ExternalWitness"],
                 "recovery_epoch_cutoff": rc["$defs"]["JournalSeed"]["properties"]["recovery_epoch_cutoff"],
                 "LogCtx": rc["$defs"]["LogCtx"], "Bundle": rc["$defs"]["Bundle"], "ExecutorCfg": rc["$defs"]["ExecutorCfg"],
                 "OriginBundle": rc["$defs"]["OriginBundle"]}
    for k, sch in schema_of.items():
        P = set(prose[k])
        S = set(sch.get("properties", {}))
        used = set(u.get("runner-contract.schema.json#" + k, {}).get("keys", {}))
        print("== %-22s prose=%-3d schema=%-3d used=%-3d prose-not-schema=%s schema-not-prose=%s schema-required=%s"
              % (k, len(P), len(S), len(used), sorted(P - S), sorted(S - P), sch.get("required")))
        if used:
            print("   schema members never used by any vector: %s" % sorted(S - used))


if __name__ == "__main__":
    main()

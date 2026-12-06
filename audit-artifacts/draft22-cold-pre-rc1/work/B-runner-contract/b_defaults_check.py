#!/usr/bin/env python3
"""Task 2: RUNNERS §2 defaults table + §2.0 per-runner overrides vs schema (types/enums/nullability) vs vectors.

For every row of the §2 table: is the "Input Key" an actual runner input (any per-runner schema branch)?
Does the documented default validate against the schema type of that key in every runner that accepts it?
How do vectors use it (explicit values; how many equal the documented default)?
For §2.0 rows: does the "Explicit null" column agree with schema nullability of that runner's key?
Writes b_defaults_check.json. Run from repo root with the venv python.
"""
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
MAIN_G = "000000000062b72c5e2ceb45fbc8587e807c155b0da735e6483dfba2f0a9c770"
# documented defaults transcribed from RUNNERS.md §2 (value column); None = not a single JSON value
DOC_DEFAULTS = {
    "pinned_network": "main", "pinned_genesis": MAIN_G, "operator_min_depth": 1, "allow_window_only": False,
    "trusted_origin_issuer_pins": [], "profile.max_name_history_entries": 16384, "max_automaton_steps": 1024,
    "max_total_0x14_steps": 16384, "is_head": True, "require_observation_bracket": True,
    "profile.recency_window_blocks": 432, "allowed_fido2_origins": [], "record_head": True, "allow_reinstatement": True,
    "is_foreign_service": False, "risk_class": None, "required_depth": None, "require_writer": None,
    "require_history": True, "mode": "activate", "expected_provisional_auth_alg": "bip340", "minimum_chainwork": 0,
    "max_tip_age_seconds": 5400, "require_witness": True, "write_token_active": True,
}


def parse_s2():
    lines = B.runners_lines()
    rows, ovr = [], []
    in2 = in20 = False
    for i, ln in enumerate(lines, 1):
        if ln.startswith("## 2. Explicit Verifier Defaults"):
            in2 = True
            continue
        if ln.startswith("### 2.0"):
            in2, in20 = False, True
            continue
        if ln.startswith("### 2.1"):
            break
        if not ln.startswith("| ") or ln.startswith("| ---") or ln.startswith("| Parameter") or ln.startswith("| Runner"):
            continue
        cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
        if in2:
            keys = re.findall(r"`([^`]+)`", cols[1])
            rows.append({"line": i, "param": cols[0], "keys": keys, "default": cols[2][:160]})
        elif in20:
            ovr.append({"line": i, "runner": re.findall(r"`([^`]+)`", cols[0]) or [cols[0]],
                        "param": re.findall(r"`([^`]+)`", cols[1]), "omitted": cols[2][:200], "null": cols[3][:200]})
    return rows, ovr


def main():
    W = B.Walker()
    rc = B.load(B.RC_SCHEMA)
    branches = {("matrix", r): b for r, b in B.schema_runner_branches(rc, "MatrixCase").items()}
    branches.update({("security", r): b for r, b in B.schema_runner_branches(rc, "SecurityCase").items()})
    rows, ovr = parse_s2()
    use = collections.defaultdict(collections.Counter)
    for suite, path in (("matrix", B.MAT), ("security", B.SEC)):
        for c in B.load(path)["cases"]:
            for k, v in c["inputs"].items():
                use[k][json.dumps(v, sort_keys=True)[:80]] += 1
    out = {"s2": [], "s2_0": []}
    for r in rows:
        for k in r["keys"]:
            where = sorted("%s:%s" % (s[0], rn) for (s, rn), b in branches.items() if k in b.get("properties", {}))
            dflt = DOC_DEFAULTS.get(k, "<n/a>")
            bad_type = []
            if dflt not in (None, "<n/a>"):
                for (s, rn), b in branches.items():
                    sch = b.get("properties", {}).get(k)
                    if sch is None:
                        continue
                    try:
                        ok = W.valid(sch, rc["$id"], dflt)
                    except Exception:  # noqa: BLE001
                        ok = None
                    if ok is False:
                        bad_type.append("%s:%s" % (s[0], rn))
            vals = use.get(k) or collections.Counter()
            out["s2"].append({"line": r["line"], "param": r["param"], "key": k, "documented_default": r["default"],
                              "is_runner_input": bool(where), "runners": where,
                              "default_rejected_by_schema_in": bad_type,
                              "vector_values": dict(vals.most_common(6)), "vector_uses": sum(vals.values())})
    for o in ovr:
        for rn in o["runner"]:
            for k in o["param"]:
                top = k.split(".")[0]
                nullable = {}
                for (s, r2), b in branches.items():
                    if r2 != rn:
                        continue
                    sch = b.get("properties", {}).get(top)
                    if sch is None:
                        nullable[s] = "absent"
                        continue
                    nullable[s] = W.valid(sch, rc["$id"], None)
                out["s2_0"].append({"line": o["line"], "runner": rn, "param": k, "null_column": o["null"],
                                    "schema_accepts_null": nullable})
    with open(os.path.join(HERE, "b_defaults_check.json"), "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    for r in out["s2"]:
        flag = "" if r["is_runner_input"] else "  <== NOT AN INPUT KEY OF ANY RUNNER"
        if r["default_rejected_by_schema_in"]:
            flag += "  <== default rejected by schema in %s" % r["default_rejected_by_schema_in"]
        print("L%-3d %-34s runners=%-3d uses=%-5d%s" % (r["line"], r["key"], len(r["runners"]), r["vector_uses"], flag))
        if r["vector_uses"]:
            print("       values: %s" % r["vector_values"])
    print("§2.0 explicit-null column vs schema nullability:")
    for o in out["s2_0"]:
        print("L%-3d %-20s %-24s null-col=%-60s schema-null=%s" % (o["line"], o["runner"], o["param"], o["null_column"][:60], o["schema_accepts_null"]))


if __name__ == "__main__":
    main()

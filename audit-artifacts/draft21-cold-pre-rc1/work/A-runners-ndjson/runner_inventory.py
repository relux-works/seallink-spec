#!/usr/bin/env python3
"""Task 3b: runner inventory & per-runner `inputs` keys: RUNNERS.md §4 tables vs vectors vs schema.

For each runner row in RUNNERS.md §4.1-§4.6 parses (Suite(s), Required, Optional) and checks:
  * runner names used by refusal-coverage-matrix.json / security-conformance.json are documented,
    counts match the "43 Security / 15 Matrix" claim, and Suite(s) column agrees with actual use;
  * every inputs key used per runner appears in Required or Optional ("undocumented keys");
  * every Required key is present in every case of that runner ("missing required");
  * the runner-contract schema per-runner `inputs` (MatrixCase/SecurityCase allOf if/then):
    its `required` == RUNNERS Required, its `properties` == RUNNERS Required+Optional.
Run from repo root with the venv python. Writes runner_inventory.json next to this script.
"""
import collections
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))


def parse_runners_md():
    text = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    rows = {}
    in4 = False
    for ln in text:
        if ln.startswith("## 4."):
            in4 = True
            continue
        if ln.startswith("## 5."):
            break
        if not in4 or not ln.startswith("| `"):
            continue
        cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
        name = re.findall(r"`([^`]+)`", cols[0])[0]
        suites = cols[1]
        req_col, opt_col = cols[2], cols[3]
        alt = None
        # special encodings
        if "*(one of)*" in req_col:
            alt = set(re.findall(r"`([^`]+)`", req_col))
            req = set()
        elif "*(Matrix)*" in req_col or "*(Security)*" in req_col:
            # e.g. `script_hex` *(Matrix)* or `script_pubkey_hex` *(Security)*
            #      `chain` + `notary` *(Security)* or `notary_act` *(Matrix)*
            req = {"matrix": set(), "security": set()}
            common = set()
            m = re.match(r"^`(\w+)` \+ (.*)$", req_col)
            rest = req_col
            if m:
                common.add(m.group(1))
                rest = m.group(2)
            for tok, which in re.findall(r"`(\w+)` \*\((Matrix|Security)\)\*", rest):
                req[which.lower()].add(tok)
            req["matrix"] |= common
            req["security"] |= common
        else:
            req = set(re.findall(r"`([^`]+)`", req_col))
        opt = set(re.findall(r"`([^`]+)`", opt_col))
        rows[name] = {"suites": suites, "required": req, "optional": opt, "one_of": alt}
    return rows


def schema_runner_inputs(rc, case_def):
    out = {}
    for br in rc["$defs"][case_def]["allOf"]:
        r = br["if"]["properties"]["runner"]["const"]
        inp = br["then"]["properties"]["inputs"]
        out[r] = {"required": set(inp.get("required", [])), "properties": set(inp.get("properties", {})),
                  "additionalProperties": inp.get("additionalProperties", "ABSENT"),
                  "has_composition": [k for k in ("oneOf", "anyOf", "allOf", "if") if k in inp]}
        if "oneOf" in inp or "anyOf" in inp:
            out[r]["composition"] = inp.get("oneOf") or inp.get("anyOf")
    return out


def main():
    md = parse_runners_md()
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))
    sch = {"matrix": schema_runner_inputs(rc, "MatrixCase"), "security": schema_runner_inputs(rc, "SecurityCase")}
    report = {"runners_documented_in_md": len(md), "md_runner_names": sorted(md)}
    uses = {}
    for suite, f in (("matrix", "vectors/refusal-coverage-matrix.json"), ("security", "vectors/security-conformance.json")):
        d = json.load(open(f, encoding="utf-8"))
        per = collections.defaultdict(lambda: {"cases": 0, "keys": collections.Counter(), "ids": []})
        for c in d["cases"]:
            r = c["runner"]
            per[r]["cases"] += 1
            per[r]["ids"].append(c.get("id") or c.get("code"))
            for k in c["inputs"]:
                per[r]["keys"][k] += 1
            per[r].setdefault("case_keysets", []).append(set(c["inputs"]))
        uses[suite] = per
        del d
    report["matrix_runner_count"] = len(uses["matrix"])
    report["security_runner_count"] = len(uses["security"])
    undocumented_runners = {s: sorted(set(uses[s]) - set(md)) for s in uses}
    report["undocumented_runners"] = undocumented_runners
    findings = collections.defaultdict(list)
    # suite column agreement
    for s in uses:
        for r in uses[s]:
            if r not in md:
                continue
            col = md[r]["suites"]
            ok = ("Both" in col) or (s == "matrix" and "Matrix" in col) or (s == "security" and "Security" in col)
            if not ok:
                findings["suite_column_mismatch"].append({"runner": r, "used_in": s, "md_suites": col})
    # documented but unused
    for r, m in md.items():
        col = m["suites"]
        for s, flag in (("matrix", ("Matrix" in col or "Both" in col)), ("security", ("Security" in col or "Both" in col))):
            if flag and r not in uses[s]:
                findings["documented_suite_but_unused"].append({"runner": r, "suite": s})
    # keys
    for s in uses:
        for r, info in sorted(uses[s].items()):
            if r not in md:
                continue
            m = md[r]
            req = m["required"][s] if isinstance(m["required"], dict) else m["required"]
            documented = set(req) | m["optional"] | (m["one_of"] or set())
            undoc = {k: n for k, n in info["keys"].items() if k not in documented}
            if undoc:
                findings["undocumented_input_keys"].append({"suite": s, "runner": r, "cases": info["cases"], "keys": undoc})
            # missing required
            miss = collections.Counter()
            miss_examples = {}
            for cid, ks in zip(info["ids"], info["case_keysets"]):
                for k in req:
                    if k not in ks:
                        miss[k] += 1
                        miss_examples.setdefault(k, cid)
                if m["one_of"] and not (ks & m["one_of"]):
                    miss["<one-of " + "|".join(sorted(m["one_of"])) + ">"] += 1
            if miss:
                findings["required_key_missing"].append({"suite": s, "runner": r, "cases": info["cases"],
                                                          "missing": dict(miss), "example_case": miss_examples})
            # documented optional never used (informative)
            # schema vs md
            sc = sch[s].get(r)
            if sc is None:
                findings["schema_missing_runner"].append({"suite": s, "runner": r})
                continue
            if sc["additionalProperties"] is not False:
                findings["schema_inputs_not_closed"].append({"suite": s, "runner": r, "additionalProperties": str(sc["additionalProperties"])})
            md_req = set(req)
            if sc["required"] != md_req:
                findings["schema_required_vs_md_required"].append({
                    "suite": s, "runner": r,
                    "schema_only_required": sorted(sc["required"] - md_req),
                    "md_only_required": sorted(md_req - sc["required"]),
                    "schema_composition": sc["has_composition"]})
            md_all = documented
            if sc["properties"] != md_all:
                findings["schema_properties_vs_md_columns"].append({
                    "suite": s, "runner": r,
                    "in_schema_not_md": sorted(sc["properties"] - md_all),
                    "in_md_not_schema": sorted(md_all - sc["properties"])})
    report["findings"] = {k: v for k, v in findings.items()}
    report["counts"] = {k: len(v) for k, v in findings.items()}
    # per-runner key usage table (compact)
    report["key_usage"] = {s: {r: dict(info["keys"]) | {"__cases__": info["cases"]} for r, info in sorted(uses[s].items())} for s in uses}
    with open(os.path.join(HERE, "runner_inventory.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, sort_keys=True, default=sorted)
    print(json.dumps({k: report[k] for k in ("runners_documented_in_md", "matrix_runner_count", "security_runner_count",
                                             "undocumented_runners", "counts")}, indent=1))


if __name__ == "__main__":
    main()

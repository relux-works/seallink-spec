#!/usr/bin/env python3
"""poc_runner_undocumented_input_keys.py - RUN-06: harness input keys that the closed runner contract admits and the
published runner-suite vectors use, but that no normative text (RUNNERS.md, spec/, profiles/, CONFORMANCE.md, or any
non-runner schema) names - some verdict-relevant, some read by no code at all.

Method: walk every case.inputs of refusal-coverage-matrix.json and security-conformance.json along the closed
schemas/runner-contract.schema.json (per-runner `inputs` + harness $defs); record every key at a harness position;
keep keys whose name occurs nowhere in the normative prose/schemas; then (1) grep which tool reads each key and
(2) delete the key from the cases that carry it and re-run the reference runner to see whether the published verdict
depends on it.

Usage: python3 -B poc_runner_undocumented_input_keys.py [--repo PATH]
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

    schema = json.loads((repo / "schemas" / "runner-contract.schema.json").read_text(encoding="utf-8"))
    defs = schema["$defs"]
    occ: dict[str, list[tuple[str, str, tuple]]] = collections.defaultdict(list)  # key -> [(kind, case_id, path)]

    def resolve(node):
        hops = 0
        while isinstance(node, dict) and "$ref" in node and node["$ref"].startswith("#/$defs/") and hops < 6:
            node = defs[node["$ref"].split("/")[-1]]
            hops += 1
        return node

    def walk(inst, node, path, kind, cid):
        node = resolve(node)
        if not isinstance(node, dict) or "$ref" in node:  # external ref = protocol object -> stop
            return
        for comb in ("oneOf", "anyOf", "allOf"):
            for sub in node.get(comb, []):
                sub = resolve(sub)
                if isinstance(sub, dict):
                    t = sub.get("type")
                    if t is None or (t == "object" and isinstance(inst, dict)) or (t == "array" and isinstance(inst, list)):
                        walk(inst, sub, path, kind, cid)
        if isinstance(inst, dict) and isinstance(node.get("properties"), dict):
            for k, v in inst.items():
                occ[k].append((kind, cid, path + (k,)))
                if k in node["properties"]:
                    walk(v, node["properties"][k], path + (k,), kind, cid)
        elif isinstance(inst, dict) and isinstance(node.get("additionalProperties"), dict):
            for k, v in inst.items():
                walk(v, node["additionalProperties"], path + (k,), kind, cid)
        elif isinstance(inst, list) and isinstance(node.get("items"), dict):
            for i, v in enumerate(inst):
                walk(v, node["items"], path + (i,), kind, cid)

    suites = {}
    for kind, fn, dn in (("matrix", "refusal-coverage-matrix.json", "MatrixCase"), ("security", "security-conformance.json", "SecurityCase")):
        doc = json.loads((repo / "vectors" / fn).read_text(encoding="utf-8"))
        table = {x["if"]["properties"]["runner"]["const"]: x["then"]["properties"]["inputs"] for x in defs[dn]["allOf"]}
        suites[kind] = {c.get("id") or c["code"]: c for c in doc["cases"]}
        for c in doc["cases"]:
            walk(c["inputs"], table[c["runner"]], (), kind, c.get("id") or c["code"])

    md = (repo / "vectors" / "RUNNERS.md").read_text(encoding="utf-8")
    prose = md + "".join(Path(p).read_text(encoding="utf-8") for p in sorted(glob.glob(str(repo / "spec" / "*.md")) + glob.glob(str(repo / "profiles" / "*.md")) + [str(repo / "CONFORMANCE.md")]))
    other = "".join(Path(p).read_text(encoding="utf-8") for p in glob.glob(str(repo / "schemas" / "*.json")) if "runner-contract" not in p)
    other += (repo / "conformance" / "schemas" / "chainview.schema.json").read_text(encoding="utf-8")
    word = lambda k, t: re.search(r"(?<![A-Za-z0-9_])" + re.escape(k) + r"(?![A-Za-z0-9_])", t) is not None  # noqa: E731
    nowhere = sorted(k for k in occ if not word(k, prose) and f'"{k}"' not in other)
    tools = {n: (repo / "tools" / n).read_text(encoding="utf-8") for n in ("build_security_suite.py", "build_refusal_matrix.py", "seallink_verifier.py", "seallink_ref.py", "speclint.py")}

    def readers(k):
        out = []
        for n, t in tools.items():
            if re.search(r"""(get\(\s*["']%s["']|\[["']%s["']\]|["']%s["']\s+in\s)""" % ((re.escape(k),) * 3), t):
                out.append(n)
        return out

    def run(kind, case):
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

    print(f"harness-level key names used by runner-suite vectors: {len(occ)}; named in NO normative text: {len(nowhere)}")
    dep_total, inert = 0, []
    for k in nowhere:
        cases = sorted({(kind, cid) for kind, cid, _ in occ[k]})
        rd = readers(k)
        dep = []
        for kind, cid in cases:
            case = suites[kind][cid]
            exp = (case.get("expected_verdict", "REFUSE"), case.get("expected_refusal"))
            c2 = copy.deepcopy(case)
            for kk, cc, path in occ[k]:
                if (kk, cc) != (kind, cid):
                    continue
                node = c2["inputs"]
                for p in path[:-1]:
                    node = node[p]
                node.pop(path[-1], None)
            if run(kind, c2) != exp:
                dep.append(cid)
        dep_total += len(dep)
        if not rd:
            inert.append(k)
        ctx = sorted({"/".join(str(x) for x in p[:-1] if not isinstance(x, int))[:40] for _, _, p in occ[k]})[:2]
        print(f"   {k:24s} cases={len(cases):3d} read-by={rd or ['NOTHING']}  verdict-dependent={len(dep)} {dep[:2]}  at={ctx}")
    print(f"\nkeys read by no tool at all (inert, yet admitted by the closed schema and populated in vectors): {inert}")
    if nowhere and dep_total:
        print(f"\nCONFIRMED: {len(nowhere)} input keys used by published runner cases are named in no normative text; removing them changes "
              f"{dep_total} published verdicts, and {len(inert)} of them are read by no code at all.")
        return 0
    print("\nNOT REPRODUCED")
    return 1


if __name__ == "__main__":
    sys.exit(main())

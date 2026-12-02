#!/usr/bin/env python3
"""Compare published fixtures with their declared conformance inputs and outputs."""
import ast
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))


def dispatch_branch(runner):
    module = ast.parse((ROOT / "tools/build_security_suite.py").read_text())
    func = next(n for n in module.body
                if isinstance(n, ast.FunctionDef) and n.name == "execute_security_case")
    return next(n for n in func.body if isinstance(n, ast.If)
                and ast.unparse(n.test) == f"runner == '{runner}'")


def input_keys_used(branch):
    keys = set()
    for node in ast.walk(branch):
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            if node.value.id == "inp" and isinstance(node.slice, ast.Constant):
                keys.add(node.slice.value)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if ast.unparse(node.func) == "inp.get" and isinstance(node.args[0], ast.Constant):
                keys.add(node.args[0].value)
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Constant):
            if ast.unparse(node.comparators[0]) == "inp":
                keys.add(node.left.value)
    return keys


def main():
    adrs = sorted((ROOT / "decisions").glob("ADR-*.md"))
    normative = list((ROOT / "spec").glob("SPEC-*.md")) + list((ROOT / "profiles").glob("PROFILE-*.md"))
    pattern = re.compile(r"SL-[A-Z]+-[0-9]{3}")
    adr_ids = {rule for path in adrs for rule in pattern.findall(path.read_text())}
    spec_ids = {rule for path in normative for rule in pattern.findall(path.read_text())}
    print(f"{len(adrs)} ADRs; {len(spec_ids)} SL identifiers in normative documents; "
          f"ADR-only SL identifiers: {sorted(adr_ids - spec_ids)}.")
    rules = (ROOT / "vectors/RUNNERS.md").read_text().splitlines()
    wire = load("vectors/wire-jcs-and-hashes.json")
    sec = load("vectors/security-conformance.json")["cases"]
    matrix = load("vectors/refusal-coverage-matrix.json")["cases"]
    print(f"Inventory: {len(sec)} security cases, {len(matrix)} matrix cases; "
          f"{len(set(c['runner'] for c in sec))} and "
          f"{len(set(c['runner'] for c in matrix))} distinct runners respectively.")

    row_pattern = re.compile(r"^\| `([a-z0-9_]+)` \| (Security|Matrix|Both) \|")
    rows = {m[1]: m[2] for line in rules if (m := row_pattern.match(line))}
    for label, cases in [("Security", sec), ("Matrix", matrix)]:
        names = {c["runner"] for c in cases}
        documented = {name for name, suite in rows.items() if suite in (label, "Both")}
        counts = dict(sorted(Counter(c["module"] for c in cases).items()))
        print(f"{label}: {len(names & documented)}/{len(names)} used runner names have a "
              f"dispatch row for this suite; missing={sorted(names - documented)}.")
        print(f"{label} module tags: {counts}")

    for section in ["jcs_positive", "jcs_negative"]:
        row = next(line for line in rules if line.startswith(f"- `{section}[]`"))
        keys = set(re.findall(r"`((?:input|raw)_(?:hex|utf8))`", row))
        affected = [case for case in wire[section] if not keys.intersection(case)]
        print(f"{section}: {len(affected)}/{len(wire[section])} cases have none "
              f"of the documented selectors {sorted(keys)}.")

    cas = [c for c in sec if c["runner"] == "journal_cas_fence"]
    print("Published CAS fixture inputs and expected result:",
          [(sorted(c["inputs"]), c["expected_refusal"]) for c in cas])
    definitions = load("schemas/runner-contract.schema.json")["$defs"]
    named_inputs = sorted(k for k in definitions if k.endswith("Inputs"))
    for key in ["MatrixCase", "SecurityCase"]:
        branches = [entry["then"]["properties"]["inputs"] for entry in definitions[key]["allOf"]]
        closed = sum(b.get("additionalProperties") is False and bool(b.get("properties"))
                     for b in branches)
        print(f"{key}: {closed}/{len(branches)} conditional inputs are currently closed; "
              f"named *Inputs definitions inspected by the lint guard: {len(named_inputs)}.")
    schema = definitions["SecurityCase"]
    contracts = {s["if"]["properties"]["runner"]["const"]: s["then"]["properties"]["inputs"]
                 for s in schema["allOf"]}
    for runner, fields in [
        ("journal_cas_fence", set(contracts["journal_cas_fence"]["properties"])),
        ("log_checkpoint", {"expect_peaks_len", "expect_cumulative_entries_count"}),
        ("tier2_name_history", {"expect_bridged_pre_registration"}),
    ]:
        unused = sorted(fields - input_keys_used(dispatch_branch(runner)))
        print(f"{runner}: declared keys absent from runner input reads: {unused}")

    continuity = [c for c in sec if c["runner"] == "continuity"]
    for case in continuity:
        seed = case["inputs"]["journal"]
        print(f"{case['id']}: seed keys {sorted(seed)}; expected {case['expected_refusal']}")
    print("continuity runner calls:", [ast.unparse(n) for n in ast.walk(dispatch_branch("continuity"))
                                       if isinstance(n, ast.Call)])

    inits = [c for c in sec if c["runner"] == "init_verifier"
             and "trusted_origin_issuer_pins" not in c["inputs"]]
    print(f"init_verifier: {len(inits)} cases omit the required documented issuer pins; "
          f"schema required={contracts['init_verifier'].get('required')}.")
    for case in inits:
        print(f"  {case['id']}: {sorted(case['inputs'])}")

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""PoC (consistency, proposed LOW): stale counts / inventory drift left by unfinished edits.

| where                         | claim                                          | actual                       |
| vectors/RUNNERS.md:24         | security-conformance.json uses "`42` runners"  | 43 (schema enum, vectors, executor) |
| OPEN-QUESTIONS.md:21          | rc1 Blind Dual-Impl Gate: "(Traces 01–08)"     | 9 live traces (README.md:66 "Traces 01–09", conformance/traces-regtest/README.md:28 Trace 09) |
| archive/rule-inventory.md:58  | SL-LDGR-004 closed templates incl. `recovery_delayed_transfer` | no such template in schemas/common.schema.json or SPEC-02 §3.1 (which has either_of_2/both_of_2/arbiter_or_both/single_use_1_of_2/guardian_slot_pending) |
| vectors/security-conformance.json | 1762 cases (floor min_security_cases 1762) | 1759 distinct: 3 pairs are byte-identical (runner, module, inputs) under different ids |
| vectors/RUNNERS.md:1-3        | version `1.0.0-draft.17` (already known to lead) | 1.0.0-draft.18 |
| vectors/RUNNERS.md:231        | opreturn_frames: exact encoding/decoding of SLNK 0x01–0x14 | 15/19 non-reserved codes; no frame vector for 0x03, 0x05, 0x08, 0x0a |
| CONFORMANCE.md:63             | "6-operator AST mutation audits"               | 4 modes (tools/mutation_audit.py --mode; README/CHANGELOG/ADR-038 "4-mode") |

Fix: update the counts/version, change the rc1 gate to Traces 01–09, correct the SL-LDGR-004 inventory row,
and delete (or differentiate) the duplicate cases and lower the floor accordingly.
"""
import collections
import hashlib
import json
import os
import re
import sys

sys.dont_write_bytecode = True  # read-only PoC: never write .pyc into tools/

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
os.chdir(ROOT)


def main() -> int:
    hits = []
    runners = open("vectors/RUNNERS.md", encoding="utf-8").read().splitlines()
    rc = json.load(open("schemas/runner-contract.schema.json", encoding="utf-8"))["$defs"]
    n_schema = len(rc["SecurityCase"]["properties"]["runner"]["enum"])
    sec = json.load(open("vectors/security-conformance.json", encoding="utf-8"))["cases"]
    n_used = len({c["runner"] for c in sec})
    ln24 = runners[23]
    m = re.search(r"`(\d+)` runners", ln24)
    print(f"RUNNERS.md:24 claims {m.group(1) if m else None} runners for security-conformance.json; "
          f"schema enum {n_schema}, used {n_used}")
    hits.append(bool(m) and int(m.group(1)) != n_schema)
    print(f"RUNNERS.md:3 {runners[2].strip()}")

    oq = open("OPEN-QUESTIONS.md", encoding="utf-8").read().splitlines()
    i_oq = next(i for i, ln in enumerate(oq, 1) if "Blind Dual-Impl Gate" in ln)
    m2 = re.search(r"Traces 01–(\d\d)", oq[i_oq - 1])
    readme = open("README.md", encoding="utf-8").read()
    tr = open("conformance/traces-regtest/README.md", encoding="utf-8").read()
    print(f"OPEN-QUESTIONS.md:{i_oq} rc1 gate covers Traces 01–{m2.group(1) if m2 else '?'}; README says "
          f"'Traces 01–09': {'Traces 01–09' in readme}; traces README has Trace 09: {'**Trace 09**' in tr}")
    hits.append(bool(m2) and m2.group(1) == "08" and "Traces 01–09" in readme)

    inv = open("archive/rule-inventory.md", encoding="utf-8").read().splitlines()
    i_inv = next(i for i, ln in enumerate(inv, 1) if ln.startswith("| `SL-LDGR-004`"))
    common = open("schemas/common.schema.json", encoding="utf-8").read()
    spec02 = open("spec/SPEC-02-ledger-and-names.md", encoding="utf-8").read()
    print(f"archive/rule-inventory.md:{i_inv} mentions recovery_delayed_transfer: "
          f"{'recovery_delayed_transfer' in inv[i_inv - 1]}; in common.schema.json: "
          f"{'recovery_delayed_transfer' in common}; in SPEC-02: {'recovery_delayed_transfer' in spec02}")
    hits.append("recovery_delayed_transfer" in inv[i_inv - 1] and "recovery_delayed_transfer" not in common
                and "recovery_delayed_transfer" not in spec02)

    groups = collections.defaultdict(list)
    for c in sec:
        k = hashlib.sha256(json.dumps({"r": c["runner"], "m": c["module"], "i": c["inputs"]},
                                      sort_keys=True).encode()).hexdigest()
        groups[k].append((c["id"], c["expected_verdict"], c["expected_refusal"]))
    dups = [g for g in groups.values() if len(g) > 1]
    floor = json.load(open("conformance/floor.json", encoding="utf-8"))
    print(f"security cases {len(sec)} (floor min_security_cases={floor['min_security_cases']}); "
          f"identical-input groups: {len(dups)} -> distinct {len(sec) - sum(len(g) - 1 for g in dups)}")
    for g in dups:
        print(f"   {g}")
    hits.append(len(dups) > 0)

    led = json.load(open("vectors/ledger-scripts-and-opreturn.json", encoding="utf-8"))
    acts = [a["code"] for a in json.load(open("registry/opreturn-actions.json", encoding="utf-8"))["actions"]
            if a["status"] != "reserved"]
    framed = {"0x" + f["script_hex"][12:14] for f in led["opreturn_frames"]}
    i231 = next(i for i, ln in enumerate(runners, 1) if ln.startswith("- `opreturn_frames`"))
    print(f"RUNNERS.md:{i231} claims exact encoding/decoding of SLNK 0x01–0x14; opreturn_frames covers "
          f"{len(framed)}/{len(acts)} non-reserved codes; missing {sorted(set(acts) - framed)}")
    conf = open("CONFORMANCE.md", encoding="utf-8").read().splitlines()
    i_c = next(i for i, ln in enumerate(conf, 1) if "6-operator AST mutation audits" in ln)
    ma = open("tools/mutation_audit.py", encoding="utf-8").read()
    modes = re.search(r'choices=\["refusal-return", "wrong-code", "boundary", "logic", "all"\]', ma) is not None
    print(f"CONFORMANCE.md:{i_c} says '6-operator AST mutation audits'; tools/mutation_audit.py --mode choices are the "
          f"4 modes refusal-return/wrong-code/boundary/logic: {modes}; README/CHANGELOG/ADR-038 say '4-mode'")
    if all(hits):
        print("CONFIRMED: 4 stale count/inventory claims (42 runners, Traces 01–08 rc1 gate, phantom "
              "recovery_delayed_transfer template, 3 duplicate cases inflating 1762)")
        return 0
    print(f"NOT REPRODUCED {hits}")
    return 1


if __name__ == "__main__":
    sys.exit(main())

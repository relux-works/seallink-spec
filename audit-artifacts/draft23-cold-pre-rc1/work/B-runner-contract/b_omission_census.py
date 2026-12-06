#!/usr/bin/env python3
"""Lead request (task 4 extension): census of OPTIONAL case.inputs keys per (suite, runner):
present/absent counts, outcome distribution when absent, and whether RUNNERS §2 / §2.0 / §2.2 or the runner's
own §4 row text states an omission default for that key (automatic text scan; refined manually in the PoC).
Clean-room: RUNNERS.md + schema + vectors only. Writes b_omission_census.json.
"""
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bcommon as B  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    L = B.runners_lines()
    md = B.parse_s4()
    rc = B.load(B.RC_SCHEMA)
    # §2 table input keys
    s2 = set()
    in2 = False
    for ln in L:
        if ln.startswith("## 2. Explicit Verifier Defaults"):
            in2 = True
            continue
        if in2 and ln.startswith("### 2.0"):
            break
        if in2 and ln.startswith("| ") and not ln.startswith("| ---") and not ln.startswith("| Parameter"):
            cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
            for t in re.findall(r"`([a-z_][a-z0-9_]*)`", cols[1]):
                s2.add(t)
    # §2.0 (runner, key)
    s20 = set()
    in20 = False
    for ln in L:
        if ln.startswith("### 2.0"):
            in20 = True
            continue
        if in20 and ln.startswith("### 2.1"):
            break
        if in20 and ln.startswith("| `") or (in20 and ln.startswith("| *(any runner")):
            cols = [c.strip() for c in ln.strip().strip("|").split(" | ")]
            r = re.findall(r"`([a-z_]+)`", cols[0])
            k = re.findall(r"`([a-z_.]+)`", cols[1])
            for rr in (r or ["*"]):
                for kk in k:
                    s20.add((rr, kk))
    census = []
    for suite, path, cdef in (("matrix", B.MAT, "MatrixCase"), ("security", B.SEC, "SecurityCase")):
        doc = B.load(path)
        br = B.schema_runner_branches(rc, cdef)
        per = collections.defaultdict(lambda: collections.defaultdict(lambda: {"present": 0, "absent": 0, "absent_outcomes": collections.Counter(), "absent_ids": []}))
        for c in doc["cases"]:
            r = c["runner"]
            props = br[r].get("properties", {})
            req = set(br[r].get("required", []))
            outcome = "%s/%s" % (c.get("expected_verdict", "REFUSE"), c["expected_refusal"])
            for k in props:
                if k in req:
                    continue
                e = per[r][k]
                if k in c["inputs"]:
                    e["present"] += 1
                else:
                    e["absent"] += 1
                    e["absent_outcomes"][outcome] += 1
                    if len(e["absent_ids"]) < 400:
                        e["absent_ids"].append([c.get("id") or c.get("code"), outcome])
        for r, keys in per.items():
            row_txt = L[md[r]["line"] - 1] if r in md else ""
            pipeline = md.get(r, {}).get("pipeline", "")
            for k, e in keys.items():
                stated = []
                if k in s2:
                    stated.append("§2")
                if (r, k) in s20 or ("*", k) in s20:
                    stated.append("§2.0")
                if k == "journal":
                    stated.append("§2.2(journal=None)")
                # runner row pipeline mentions the key with a default/condition word nearby
                for m in re.finditer(r"`%s`" % re.escape(k), pipeline):
                    win = pipeline[max(0, m.start() - 80): m.end() + 120]
                    if re.search(r"default|omitted|if `|when `|optional|absent|None|null", win):
                        stated.append("§4-row")
                        break
                census.append({"suite": suite, "runner": r, "key": k, "present": e["present"], "absent": e["absent"],
                               "absent_outcomes": dict(e["absent_outcomes"]), "stated": sorted(set(stated)),
                               "is_assertion": bool(re.match(r"^(expect_|expected_cursor$)", k)),
                               "absent_ids": e["absent_ids"]})
        del doc
    with open(os.path.join(HERE, "b_omission_census.json"), "w", encoding="utf-8") as f:
        json.dump(census, f, indent=1, sort_keys=True)
    print("§2 keys:", sorted(s2))
    print("§2.0 pairs:", sorted(s20))
    n = 0
    for row in sorted(census, key=lambda x: (x["runner"], x["key"], x["suite"])):
        if row["is_assertion"] or row["absent"] == 0 or row["present"] == 0:
            continue
        n += 1
        print("%-3s %-22s %-34s pres=%-4d abs=%-4d stated=%-26s absent-outcomes=%s" % (
            row["suite"][0], row["runner"], row["key"], row["present"], row["absent"], ",".join(row["stated"]) or "-",
            dict(sorted(row["absent_outcomes"].items(), key=lambda kv: -kv[1])[:4])))
    print("rows (non-assertion, both present and absent):", n)


if __name__ == "__main__":
    main()

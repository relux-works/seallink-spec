#!/usr/bin/env python3
"""Check the captured primary CI evidence, not the current remote status or any mutant."""
from pathlib import Path
import json
import re
here = Path(__file__).resolve().parent
head = "fe8cc226fa1f4105bb15206e7299936c70227b0c"
docs = [json.loads(s) for s in (here/"logs/hosted-jobs.log").read_text().splitlines() if s.startswith("{")]
metrics = (here/"logs/hosted-mutation-results.log").read_text()
floors = json.loads((here.parents[1]/"conformance/floor.json").read_text())["mutation_min_kill_pct"]["vectors_only"]["verifier"]
assert {d["workflowName"] for d in docs}=={"CI","Release"}
for d in docs:
    assert d['headSha']==head and d['conclusion']=="failure"
    jobs = [j for j in d['jobs'] if j['conclusion']=='failure']
    assert len(jobs)==1
    m = re.fullmatch(r"Honest Vectors-Only Mutation Audit \(verifier / (\w+)\)", jobs[0]["name"])
    assert m
    mode = m.group(1)
    line = next(s for s in metrics.splitlines() if f"mode={mode}," in s)
    pattern = r"(\d+)/(\d+) killed .*exception=(\d+), timeout=(\d+), not_killed=(\d+)\."
    n, total, exceptions, timeouts, unkilled = map(int,re.search(pattern,line).groups())
    assert exceptions==0 and timeouts==unkilled==total-n and n/total*100 < floors[mode]
    assert sum(j['name'].startswith("Mutation Audit (") and j['conclusion']=="success" for j in d['jobs']) == 11
    print(f"{d['workflowName']}: {mode}={n}/{total}, threshold={floors[mode]}%, timeouts={timeouts}; all 11 full-oracle jobs passed.")

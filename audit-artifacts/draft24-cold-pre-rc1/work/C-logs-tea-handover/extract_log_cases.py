#!/usr/bin/env python3
"""Extract 0x14 log / TEA / handover / fraud related cases from vectors/security-conformance.json into a scratch file.
Run from repo root: venv python -P -s <this> [out_path]"""
import json, sys, re
from pathlib import Path
out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/claude-1001/s/511564478008/scratchpad/c-slice/log_cases.json")
d = json.load(open("vectors/security-conformance.json"))
cases = d["cases"] if isinstance(d, dict) and "cases" in d else d
LOG_RUNNERS = {"log_checkpoint", "log_fraud", "notary_act", "credential", "release", "artifact_ticket"}
sel = []
for c in cases:
    s = json.dumps(c["inputs"], sort_keys=True)
    hit = c["runner"] in ("log_checkpoint", "log_fraud") or ("log_ctx" in s) or ("trusted_epoch_anchor" in s) or ("seallink-log-checkpoint/1" in s)
    if hit:
        sel.append(c)
out.parent.mkdir(parents=True, exist_ok=True)
json.dump(sel, open(out, "w"))
from collections import Counter
print("total cases:", len(cases), "selected:", len(sel))
print(Counter(c["runner"] for c in sel))
print("with TEA:", sum(1 for c in sel if "trusted_epoch_anchor" in json.dumps(c["inputs"])))
print("d24 ids:", sum(1 for c in sel if c["id"].startswith("d24-")))
